//! Axum HTTP router: public health & OIDC auth, internal Bearer-protected ingest,
//! strictly admin@passi.cloud protected API endpoints, and static Web UI.

use crate::{
    alerts,
    archive::{S3ArchiveConfig, archive_pending_days},
    auth::{
        self, LOGGED_OUT_COOKIE_NAME, McpOAuthConfig, OidcConfig, SessionKey,
        clear_logged_out_cookie, clear_session_cookie, make_logged_out_cookie, make_session_cookie,
        read_cookie, read_session_user, verify_bearer_token,
    },
    models::{ContainerSample, HostIngestPayload, HostSample, LatestSnapshot, SecuritySample},
    probes::{ProbeConfig, ProbeDeltaState},
    store::MonitorStore,
};
use axum::{
    Json, Router,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

pub struct ComputedIngestSamples {
    pub host: HostSample,
    pub containers: Vec<ContainerSample>,
    pub oom_deltas: Vec<(String, u64)>,
    pub restart_deltas: Vec<(String, u64)>,
}

#[derive(Default)]
pub struct PrevCounters {
    pub host_ts: Option<i64>,
    pub cpu_user: u64,
    pub cpu_nice: u64,
    pub cpu_system: u64,
    pub cpu_idle: u64,
    pub cpu_iowait: u64,
    pub cpu_irq: u64,
    pub cpu_softirq: u64,
    pub cpu_steal: u64,
    pub net_rx: u64,
    pub net_tx: u64,
    pub net_errs: u64,
    pub disk_read: u64,
    pub disk_write: u64,
    pub containers: HashMap<String, (i64, u64, u64, u64)>, // (ts, cpu_usec, restarts, oom_kills)
}

#[derive(Clone)]
pub struct AppState {
    pub store: MonitorStore,
    pub session_key: SessionKey,
    pub admin_emails: HashSet<String>,
    pub ingest_token: String,
    pub oidc: Option<OidcConfig>,
    pub mcp_oauth: Option<McpOAuthConfig>,
    pub wwwroot: PathBuf,
    pub latest: Arc<RwLock<LatestSnapshot>>,
    pub prev: Arc<Mutex<PrevCounters>>,
    pub probe_cfg: ProbeConfig,
    pub probe_delta: Arc<tokio::sync::Mutex<ProbeDeltaState>>,
    pub http_client: reqwest::Client,
    pub s3_archive: Option<S3ArchiveConfig>,
}

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default = "default_range")]
    pub range: String,
    pub service: Option<String>,
    pub level: Option<String>,
    pub q: Option<String>,
    pub before_id: Option<i64>,
    #[serde(default = "default_log_limit")]
    pub limit: i64,
}

fn default_log_limit() -> i64 {
    200
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
}

#[derive(Deserialize)]
pub struct RangeQuery {
    #[serde(default = "default_range")]
    pub range: String,
    pub name: Option<String>,
}

fn default_range() -> String {
    "1h".to_owned()
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/auth/login", get(auth_login))
        .route("/auth/callback", get(auth_callback))
        .route("/auth/logout", post(auth_logout))
        .route("/internal/v1/ingest", post(internal_ingest))
        .route("/api/v1/me", get(api_me))
        .route("/api/v1/overview", get(api_overview))
        .route("/api/v1/history/host", get(api_history_host))
        .route("/api/v1/history/containers", get(api_history_containers))
        .route("/api/v1/history/databases", get(api_history_databases))
        .route("/api/v1/history/security", get(api_history_security))
        .route("/api/v1/audit", get(api_audit))
        .route("/api/v1/incidents", get(api_incidents))
        .route("/api/v1/incidents/{id}/ack", post(api_ack_incident))
        .route("/api/v1/logs", get(api_logs))
        .route("/api/v1/logs/stats", get(api_logs_stats))
        .route("/api/v1/logs/archive-now", post(api_logs_archive_now))
        .route(
            "/.well-known/oauth-protected-resource",
            get(crate::mcp::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(crate::mcp::protected_resource_metadata),
        )
        .route(
            "/mcp",
            post(crate::mcp::mcp_endpoint)
                .get(crate::mcp::mcp_method_not_allowed)
                .delete(crate::mcp::mcp_method_not_allowed),
        )
        .route("/", get(serve_index))
        .route("/styles.css", get(serve_css))
        .route("/charts.js", get(serve_charts_js))
        .route("/app.js", get(serve_app_js))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

async fn auth_login(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "OIDC is not configured" })),
        )
            .into_response();
    };
    let force_login = read_cookie(&headers, LOGGED_OUT_COOKIE_NAME).is_some();
    match oidc.start_login(force_login).await {
        Ok(url) => Redirect::temporary(&url).into_response(),
        Err(msg) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn auth_callback(State(state): State<AppState>, Query(q): Query<CallbackQuery>) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "OIDC is not configured" })),
        )
            .into_response();
    };
    let (Some(code), Some(st)) = (q.code.as_deref(), q.state.as_deref()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Missing OIDC code or state" })),
        )
            .into_response();
    };
    match oidc.finish_login(code, st).await {
        Ok(user) => {
            let cookie = make_session_cookie(&state.session_key, &user, oidc.secure_cookies);
            let clear_lo = clear_logged_out_cookie(oidc.secure_cookies);
            let mut resp = Redirect::temporary("/").into_response();
            let headers = resp.headers_mut();
            if let Ok(v) = cookie.parse() {
                headers.append(header::SET_COOKIE, v);
            }
            if let Ok(v) = clear_lo.parse() {
                headers.append(header::SET_COOKIE, v);
            }
            resp
        }
        Err(msg) => (StatusCode::FORBIDDEN, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn auth_logout(State(state): State<AppState>) -> Response {
    let secure = state.oidc.as_ref().is_some_and(|o| o.secure_cookies);
    let clear = clear_session_cookie(secure);
    let logged_out = make_logged_out_cookie(secure);
    let mut resp = Json(json!({ "logged_out": true })).into_response();
    let headers = resp.headers_mut();
    if let Ok(v) = clear.parse() {
        headers.append(header::SET_COOKIE, v);
    }
    if let Ok(v) = logged_out.parse() {
        headers.append(header::SET_COOKIE, v);
    }
    resp
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<auth::SessionUser, Response> {
    read_session_user(headers, &state.session_key, &state.admin_emails).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Authentication required" })),
        )
            .into_response()
    })
}

async fn api_me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match require_admin(&state, &headers) {
        Ok(user) => Json(json!({
            "authenticated": true,
            "email": user.email,
        }))
        .into_response(),
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "authenticated": false })),
        )
            .into_response(),
    }
}

async fn internal_ingest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<HostIngestPayload>,
) -> Response {
    if !verify_bearer_token(&headers, &state.ingest_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid ingest token" })),
        )
            .into_response();
    }

    let now_ts = payload.ts.unwrap_or_else(|| Utc::now().timestamp());
    let ComputedIngestSamples {
        host: host_sample,
        containers: container_samples,
        oom_deltas,
        restart_deltas,
    } = compute_samples_from_payload(&state.prev, &payload, now_ts);

    if let Err(err) = state
        .store
        .insert_host_and_containers(&host_sample, &container_samples)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response();
    }

    if let Err(err) = state.store.upsert_secrets_audit(&payload.secrets_audit) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response();
    }

    if !payload.logs.is_empty()
        && let Err(err) = state.store.insert_service_logs(&payload.logs)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response();
    }

    // WireGuard active peer summary (handshake within last 3 minutes)
    let wg_total = payload.wireguard.len() as i64;
    let wg_active = payload
        .wireguard
        .iter()
        .filter(|p| p.latest_handshake > 0 && (now_ts - p.latest_handshake) <= 180)
        .count() as i64;
    let wg_rx: u64 = payload.wireguard.iter().map(|p| p.rx_bytes).sum();
    let wg_tx: u64 = payload.wireguard.iter().map(|p| p.tx_bytes).sum();

    // Poll HAProxy right alongside host ingest so HTTP deltas align cleanly
    let (h2, h4, h5, haproxy_backends) = {
        let mut delta = state.probe_delta.lock().await;
        crate::probes::poll_haproxy(
            &state.http_client,
            &state.probe_cfg.haproxy_stats_url,
            &mut delta,
        )
        .await
    };

    let sec_sample = SecuritySample {
        ts: now_ts,
        ssh_failed_delta: payload.ssh_failed_delta.max(0),
        http_2xx_delta: h2,
        http_4xx_delta: h4,
        http_5xx_delta: h5,
        wg_active_peers: wg_active,
        wg_total_peers: wg_total,
        wg_rx_total_b: wg_rx,
        wg_tx_total_b: wg_tx,
        failed_units: payload.failed_systemd_units.len() as i64,
    };
    let _ = state.store.insert_security_sample(&sec_sample);

    alerts::evaluate_host_and_containers(
        &state.store,
        &host_sample,
        &container_samples,
        &oom_deltas,
        &restart_deltas,
        payload.infra_pull.as_ref(),
        &payload.failed_systemd_units,
        now_ts,
    );
    alerts::evaluate_security(&state.store, &sec_sample, now_ts);
    alerts::evaluate_os_updates(&state.store, payload.os_updates.as_ref(), now_ts);

    {
        let mut latest = state.latest.write().expect("latest lock poisoned");
        latest.host = Some(host_sample);
        latest.containers = container_samples;
        latest.security = Some(sec_sample);
        if !haproxy_backends.is_empty() {
            latest.haproxy_backends = haproxy_backends;
        }
        latest.wireguard = payload.wireguard;
        latest.infra_pull = payload.infra_pull;
        latest.failed_systemd_units = payload.failed_systemd_units;
        if payload.os_updates.is_some() {
            latest.os_updates = payload.os_updates;
        }
        latest.updated_at = Some(now_ts);
    }

    Json(json!({ "ok": true, "ts": now_ts })).into_response()
}

pub fn compute_samples_from_payload(
    prev_lock: &Arc<Mutex<PrevCounters>>,
    payload: &HostIngestPayload,
    now_ts: i64,
) -> ComputedIngestSamples {
    let mut prev = prev_lock.lock().expect("prev lock poisoned");
    let h = &payload.host;

    let (
        cpu_total_pct,
        cpu_user_pct,
        cpu_sys_pct,
        cpu_iowait_pct,
        cpu_steal_pct,
        net_rx_bps,
        net_tx_bps,
        net_err_delta,
        disk_read_bps,
        disk_write_bps,
    ) = if let Some(prev_ts) = prev.host_ts {
        let dt = (now_ts - prev_ts).max(1) as f64;
        let d_user =
            h.cpu_user.saturating_sub(prev.cpu_user) + h.cpu_nice.saturating_sub(prev.cpu_nice);
        let d_sys = h.cpu_system.saturating_sub(prev.cpu_system)
            + h.cpu_irq.saturating_sub(prev.cpu_irq)
            + h.cpu_softirq.saturating_sub(prev.cpu_softirq);
        let d_idle = h.cpu_idle.saturating_sub(prev.cpu_idle);
        let d_iowait = h.cpu_iowait.saturating_sub(prev.cpu_iowait);
        let d_steal = h.cpu_steal.saturating_sub(prev.cpu_steal);
        let d_total = (d_user + d_sys + d_idle + d_iowait + d_steal).max(1) as f64;

        let u_pct = (d_user as f64 / d_total) * 100.0;
        let s_pct = (d_sys as f64 / d_total) * 100.0;
        let io_pct = (d_iowait as f64 / d_total) * 100.0;
        let st_pct = (d_steal as f64 / d_total) * 100.0;
        let tot_pct = (100.0 - (d_idle as f64 / d_total) * 100.0).clamp(0.0, 100.0);

        let rx_bps = h.net_rx_bytes.saturating_sub(prev.net_rx) as f64 / dt;
        let tx_bps = h.net_tx_bytes.saturating_sub(prev.net_tx) as f64 / dt;
        let err_d = h.net_errs.saturating_sub(prev.net_errs);
        let dr_bps = h.disk_read_bytes.saturating_sub(prev.disk_read) as f64 / dt;
        let dw_bps = h.disk_write_bytes.saturating_sub(prev.disk_write) as f64 / dt;

        (
            round2(tot_pct),
            round2(u_pct),
            round2(s_pct),
            round2(io_pct),
            round2(st_pct),
            round2(rx_bps),
            round2(tx_bps),
            err_d,
            round2(dr_bps),
            round2(dw_bps),
        )
    } else {
        (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0, 0.0, 0.0)
    };

    prev.host_ts = Some(now_ts);
    prev.cpu_user = h.cpu_user;
    prev.cpu_nice = h.cpu_nice;
    prev.cpu_system = h.cpu_system;
    prev.cpu_idle = h.cpu_idle;
    prev.cpu_iowait = h.cpu_iowait;
    prev.cpu_irq = h.cpu_irq;
    prev.cpu_softirq = h.cpu_softirq;
    prev.cpu_steal = h.cpu_steal;
    prev.net_rx = h.net_rx_bytes;
    prev.net_tx = h.net_tx_bytes;
    prev.net_errs = h.net_errs;
    prev.disk_read = h.disk_read_bytes;
    prev.disk_write = h.disk_write_bytes;

    let mem_used_b = h.mem_total_b.saturating_sub(h.mem_avail_b);
    let swap_used_b = h.swap_total_b.saturating_sub(h.swap_free_b);

    let host_sample = HostSample {
        ts: now_ts,
        cpu_total_pct,
        cpu_user_pct,
        cpu_sys_pct,
        cpu_iowait_pct,
        cpu_steal_pct,
        load1: h.load1,
        load5: h.load5,
        load15: h.load15,
        mem_total_b: h.mem_total_b,
        mem_used_b,
        mem_avail_b: h.mem_avail_b,
        mem_cached_b: h.mem_cached_b,
        swap_total_b: h.swap_total_b,
        swap_used_b,
        net_rx_bps,
        net_tx_bps,
        net_rx_total_b: h.net_rx_bytes,
        net_tx_total_b: h.net_tx_bytes,
        net_err_delta,
        tcp_established: h.tcp_established,
        tcp_time_wait: h.tcp_time_wait,
        disk_read_bps,
        disk_write_bps,
        disk_root_used_b: h.disk_root_used_b,
        disk_root_total_b: h.disk_root_total_b,
        disk_root_inode_pct: round2(h.disk_root_inode_pct),
        disk_data_used_b: h.disk_data_used_b,
        disk_data_total_b: h.disk_data_total_b,
        disk_data_inode_pct: round2(h.disk_data_inode_pct),
        uptime_sec: h.uptime_sec,
    };

    let cores = h.cpu_cores.max(1) as f64;
    let mut containers = Vec::with_capacity(payload.containers.len());
    let mut oom_deltas = Vec::new();
    let mut restart_deltas = Vec::new();

    for c in &payload.containers {
        let cpu_pct = if let Some(&(p_ts, p_usec, p_restarts, p_oom)) = prev.containers.get(&c.name)
        {
            let dt = (now_ts - p_ts).max(1) as f64;
            if c.oom_kills > p_oom {
                oom_deltas.push((c.name.clone(), c.oom_kills - p_oom));
            }
            if c.restarts > p_restarts {
                restart_deltas.push((c.name.clone(), c.restarts - p_restarts));
            }
            if c.cpu_usage_usec >= p_usec {
                let d_sec = (c.cpu_usage_usec - p_usec) as f64 / 1_000_000.0;
                round2(((d_sec / dt) / cores * 100.0).clamp(0.0, 100.0))
            } else {
                0.0
            }
        } else {
            0.0
        };
        prev.containers.insert(
            c.name.clone(),
            (now_ts, c.cpu_usage_usec, c.restarts, c.oom_kills),
        );
        containers.push(ContainerSample {
            ts: now_ts,
            name: c.name.clone(),
            state: c.state.clone(),
            health: c.health.clone(),
            cpu_pct,
            mem_bytes: c.mem_bytes,
            mem_limit_bytes: c.mem_limit_bytes,
            pids: c.pids,
            restarts: c.restarts,
            oom_kills: c.oom_kills,
            uptime_sec: c.uptime_sec,
        });
    }

    ComputedIngestSamples {
        host: host_sample,
        containers,
        oom_deltas,
        restart_deltas,
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

async fn api_overview(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let now_ts = Utc::now().timestamp();
    let mut snapshot = state.latest.read().expect("latest lock poisoned").clone();
    if snapshot.databases.is_none() {
        snapshot.databases = state.store.latest_db_sample();
    }
    let forecast = state.store.compute_disk_forecast(now_ts);
    let incidents = state.store.list_incidents(100).unwrap_or_default();
    let active_incidents: Vec<_> = incidents
        .iter()
        .filter(|i| i.resolved_at.is_none())
        .cloned()
        .collect();

    Json(json!({
        "now": now_ts,
        "snapshot": snapshot,
        "disk_forecast": forecast,
        "active_incidents": active_incidents,
        "active_incident_count": active_incidents.len(),
    }))
    .into_response()
}

async fn api_history_host(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let now_ts = Utc::now().timestamp();
    match state.store.query_host_history(&q.range, now_ts) {
        Ok(points) => Json(json!({ "range": q.range, "points": points })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn api_history_containers(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let now_ts = Utc::now().timestamp();
    match state
        .store
        .query_container_history(&q.range, q.name.as_deref(), now_ts)
    {
        Ok(points) => Json(json!({
            "range": q.range,
            "name": q.name,
            "points": points
        }))
        .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn api_history_databases(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let now_ts = Utc::now().timestamp();
    match state.store.query_db_history(&q.range, now_ts) {
        Ok(points) => Json(json!({ "range": q.range, "points": points })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn api_history_security(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let now_ts = Utc::now().timestamp();
    match state.store.query_security_history(&q.range, now_ts) {
        Ok(points) => Json(json!({ "range": q.range, "points": points })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn api_audit(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    match state.store.list_secrets_audit(100) {
        Ok(rows) => Json(json!({ "rows": rows })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn api_incidents(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    match state.store.list_incidents(200) {
        Ok(incidents) => Json(json!({ "incidents": incidents })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn api_ack_incident(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let now_ts = Utc::now().timestamp();
    match state.store.acknowledge_incident(id, now_ts) {
        Ok(true) => {
            Json(json!({ "ok": true, "id": id, "acknowledged_at": now_ts })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Incident not found" })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn api_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let now_ts = Utc::now().timestamp();
    let span = crate::store::range_to_secs(&q.range).min(crate::store::LOG_RETENTION_DAYS * 86400);
    let since_ms = (now_ts - span) * 1000;
    let logs = match state.store.query_service_logs(
        since_ms,
        q.service.as_deref(),
        q.level.as_deref(),
        q.q.as_deref(),
        q.before_id,
        q.limit,
    ) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err })),
            )
                .into_response();
        }
    };
    let services = state.store.list_log_services().unwrap_or_default();
    let stats = state
        .store
        .log_storage_stats(
            state.s3_archive.is_some(),
            state.s3_archive.as_ref().map(|c| c.bucket.clone()),
        )
        .ok();
    Json(json!({
        "logs": logs,
        "services": services,
        "stats": stats,
    }))
    .into_response()
}

async fn api_logs_stats(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    match state.store.log_storage_stats(
        state.s3_archive.is_some(),
        state.s3_archive.as_ref().map(|c| c.bucket.clone()),
    ) {
        Ok(stats) => Json(stats).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn api_logs_archive_now(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let Some(cfg) = state.s3_archive.as_ref() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "S3/R2 archive is not configured" })),
        )
            .into_response();
    };
    match archive_pending_days(&state.store, &state.http_client, cfg).await {
        Ok(days) => Json(json!({ "ok": true, "archived": days })).into_response(),
        Err(err) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": err }))).into_response(),
    }
}

async fn serve_static(wwwroot: &Path, filename: &str, content_type: &'static str) -> Response {
    let path = wwwroot.join(filename);
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, content_type),
                (header::CACHE_CONTROL, "no-store"),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Not Found").into_response(),
    }
}

async fn serve_index(State(state): State<AppState>) -> Response {
    serve_static(&state.wwwroot, "index.html", "text/html; charset=utf-8").await
}

async fn serve_css(State(state): State<AppState>) -> Response {
    serve_static(&state.wwwroot, "styles.css", "text/css; charset=utf-8").await
}

async fn serve_charts_js(State(state): State<AppState>) -> Response {
    serve_static(
        &state.wwwroot,
        "charts.js",
        "application/javascript; charset=utf-8",
    )
    .await
}

async fn serve_app_js(State(state): State<AppState>) -> Response {
    serve_static(
        &state.wwwroot,
        "app.js",
        "application/javascript; charset=utf-8",
    )
    .await
}
