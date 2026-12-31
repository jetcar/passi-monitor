use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use chrono::Utc;
use passi_monitor::{
    api::{AppState, PrevCounters, build_router},
    archive::{S3ArchiveConfig, gzip_ndjson, sign_put_headers},
    auth::{SessionKey, SessionUser, make_session_cookie, parse_admin_emails},
    models::{
        ContainerRawMetric, HostIngestPayload, HostRawMetrics, IngestLogEntry, LatestSnapshot,
        SecretsAuditRow, ServiceLogRow,
    },
    probes::{ProbeConfig, ProbeDeltaState, parse_haproxy_csv, parse_redis_info},
    store::MonitorStore,
};
use serde_json::Value;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
};
use tempfile::TempDir;
use tower::ServiceExt;

fn test_state() -> (AppState, TempDir) {
    let dir = TempDir::new().unwrap();
    let store = MonitorStore::open(&dir.path().join("monitor.db")).unwrap();
    let state = AppState {
        store,
        session_key: SessionKey::from_secret("unit-test-session-secret-0123456789"),
        admin_emails: parse_admin_emails(Some("admin@passi.cloud")),
        ingest_token: "test-ingest-token-xyz".to_owned(),
        oidc: None,
        wwwroot: PathBuf::from("web"),
        latest: Arc::new(RwLock::new(LatestSnapshot::default())),
        prev: Arc::new(Mutex::new(PrevCounters::default())),
        probe_cfg: ProbeConfig {
            postgres_url: None,
            redis_addr: "127.0.0.1:1".to_owned(),
            haproxy_stats_url: "http://127.0.0.1:1/;csv".to_owned(),
        },
        probe_delta: Arc::new(tokio::sync::Mutex::new(ProbeDeltaState::default())),
        http_client: reqwest::Client::new(),
        s3_archive: None,
    };
    (state, dir)
}

fn sample_payload(
    ts: i64,
    cpu_user: u64,
    cpu_idle: u64,
    c_usec: u64,
    restarts: u64,
    oom: u64,
) -> HostIngestPayload {
    HostIngestPayload {
        ts: Some(ts),
        host: HostRawMetrics {
            cpu_user,
            cpu_nice: 0,
            cpu_system: 100,
            cpu_idle,
            cpu_iowait: 10,
            cpu_irq: 0,
            cpu_softirq: 0,
            cpu_steal: 5,
            load1: 0.42,
            load5: 0.35,
            load15: 0.28,
            mem_total_b: 2_000_000_000,
            mem_avail_b: 1_200_000_000,
            mem_cached_b: 500_000_000,
            swap_total_b: 2_000_000_000,
            swap_free_b: 1_900_000_000,
            net_rx_bytes: 1_000_000 + (ts as u64) * 1000,
            net_tx_bytes: 500_000 + (ts as u64) * 500,
            net_errs: 0,
            tcp_established: 42,
            tcp_time_wait: 7,
            disk_read_bytes: 2_000_000,
            disk_write_bytes: 4_000_000,
            disk_root_used_b: 13_000_000_000,
            disk_root_total_b: 40_000_000_000,
            disk_root_inode_pct: 12.5,
            disk_data_used_b: 1_500_000_000,
            disk_data_total_b: 10_000_000_000,
            disk_data_inode_pct: 3.1,
            uptime_sec: 86400,
            cpu_cores: 2,
        },
        containers: vec![ContainerRawMetric {
            name: "passi-rust".to_owned(),
            state: "running".to_owned(),
            health: "healthy".to_owned(),
            cpu_usage_usec: c_usec,
            mem_bytes: 32_000_000,
            mem_limit_bytes: 256_000_000,
            pids: 12,
            restarts,
            oom_kills: oom,
            uptime_sec: 3600,
        }],
        wireguard: vec![],
        infra_pull: None,
        failed_systemd_units: vec![],
        ssh_failed_delta: 0,
        secrets_audit: vec![SecretsAuditRow {
            id: 1,
            ts: "2026-12-31T10:00:00Z".to_owned(),
            actor: "agent:ai-agent-mcp".to_owned(),
            actor_role: "agent_write".to_owned(),
            action: "rotate_pg_password".to_owned(),
            service: Some("postgres".to_owned()),
            key: Some("POSTGRES_PASSWORD".to_owned()),
            detail: Some("v2".to_owned()),
        }],
        logs: vec![],
    }
}

#[tokio::test]
async fn unauthenticated_api_returns_401() {
    let (state, _dir) = test_state();
    let app = build_router(state);

    let res = app
        .clone()
        .oneshot(
            Request::get("/api/v1/overview")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res_health = app
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res_health.status(), StatusCode::OK);
}

#[tokio::test]
async fn non_admin_cookie_is_rejected_while_admin_cookie_succeeds() {
    let (state, _dir) = test_state();
    let bad_user = SessionUser {
        email: "other@example.com".to_owned(),
        exp: Utc::now().timestamp() + 3600,
    };
    let bad_cookie = make_session_cookie(&state.session_key, &bad_user, false);
    let good_user = SessionUser {
        email: "admin@passi.cloud".to_owned(),
        exp: Utc::now().timestamp() + 3600,
    };
    let good_cookie = make_session_cookie(&state.session_key, &good_user, false);
    let app = build_router(state);

    let res_bad = app
        .clone()
        .oneshot(
            Request::get("/api/v1/me")
                .header(header::COOKIE, bad_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_bad.status(), StatusCode::UNAUTHORIZED);

    let res_good = app
        .oneshot(
            Request::get("/api/v1/me")
                .header(header::COOKIE, good_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_good.status(), StatusCode::OK);
}

#[tokio::test]
async fn ingest_auth_deltas_rollups_and_incidents() {
    let (state, _dir) = test_state();
    let admin_cookie = make_session_cookie(
        &state.session_key,
        &SessionUser {
            email: "admin@passi.cloud".to_owned(),
            exp: Utc::now().timestamp() + 3600,
        },
        false,
    );
    let app = build_router(state);

    // Reject missing/invalid bearer token
    let p1 = sample_payload(1_700_000_000, 1000, 9000, 1_000_000, 0, 0);
    let res_unauth = app
        .clone()
        .oneshot(
            Request::post("/internal/v1/ingest")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&p1).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_unauth.status(), StatusCode::UNAUTHORIZED);

    // First valid ingest
    let res1 = app
        .clone()
        .oneshot(
            Request::post("/internal/v1/ingest")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer test-ingest-token-xyz")
                .body(Body::from(serde_json::to_vec(&p1).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res1.status(), StatusCode::OK);

    // Second ingest 30s later with CPU activity + 1 OOM kill
    let p2 = sample_payload(1_700_000_030, 1500, 9500, 4_000_000, 1, 1);
    let res2 = app
        .clone()
        .oneshot(
            Request::post("/internal/v1/ingest")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer test-ingest-token-xyz")
                .body(Body::from(serde_json::to_vec(&p2).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res2.status(), StatusCode::OK);

    // Third ingest where container restarted (cpu_usage_usec reset lower -> must clamp to 0, no panic)
    let p3 = sample_payload(1_700_000_060, 1600, 10400, 100_000, 1, 1);
    let res3 = app
        .clone()
        .oneshot(
            Request::post("/internal/v1/ingest")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer test-ingest-token-xyz")
                .body(Body::from(serde_json::to_vec(&p3).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res3.status(), StatusCode::OK);

    // Verify incidents recorded OOM & restart and can be acknowledged
    let inc_res = app
        .clone()
        .oneshot(
            Request::get("/api/v1/incidents")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inc_res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(inc_res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    let list = v["incidents"].as_array().unwrap();
    assert!(
        list.iter()
            .any(|i| i["rule_key"] == "container_oom:passi-rust")
    );
    assert!(
        list.iter()
            .any(|i| i["rule_key"] == "container_restart:passi-rust")
    );

    let id = list[0]["id"].as_i64().unwrap();
    let ack_res = app
        .oneshot(
            Request::post(format!("/api/v1/incidents/{id}/ack"))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ack_res.status(), StatusCode::OK);
}

#[test]
fn parsers_handle_redis_and_haproxy_formats() {
    let redis_txt = "# Memory\r\nused_memory:2097152\r\nused_memory_peak:4194304\r\n# Clients\r\nconnected_clients:5\r\n# Stats\r\nkeyspace_hits:90\r\nkeyspace_misses:10\r\nevicted_keys:0\r\n# Keyspace\r\ndb0:keys=42,expires=10,avg_ttl=1000\r\n";
    let r = parse_redis_info(redis_txt);
    assert_eq!(r.used_memory, 2_097_152);
    assert_eq!(r.clients, 5);
    assert_eq!(r.keys, 42);
    assert!((r.hit_pct - 90.0).abs() < 0.01);

    let csv = "# pxname,svname,scur,status,hrsp_2xx,hrsp_4xx,hrsp_5xx,rtime\nhttps_front,FRONTEND,12,OPEN,1000,25,2,0\npassiwebapi_rust,BACKEND,3,UP,500,10,1,14\n";
    let h = parse_haproxy_csv(csv);
    assert_eq!(h.total_2xx, 1000);
    assert_eq!(h.total_4xx, 25);
    assert_eq!(h.total_5xx, 2);
    assert_eq!(h.backends.len(), 1);
    assert_eq!(h.backends[0].name, "passiwebapi_rust");
    assert_eq!(h.backends[0].rtime_ms, 14);
}

#[tokio::test]
async fn logs_auth_filter_prune_and_s3_archive_helpers() {
    let (state, _dir) = test_state();
    let admin_cookie = make_session_cookie(
        &state.session_key,
        &SessionUser {
            email: "admin@passi.cloud".to_owned(),
            exp: Utc::now().timestamp() + 3600,
        },
        false,
    );
    let now_ts = Utc::now().timestamp();
    let now_ms = now_ts * 1000;
    state
        .store
        .insert_service_logs(&[
            IngestLogEntry {
                ts_ms: now_ms - 5_000,
                service: "passi-rust".to_owned(),
                level: "info".to_owned(),
                message: "GET /health 200".to_owned(),
            },
            IngestLogEntry {
                ts_ms: now_ms - 4_000,
                service: "passi-rust".to_owned(),
                level: "error".to_owned(),
                message: "upstream timeout on oauth".to_owned(),
            },
            IngestLogEntry {
                ts_ms: now_ms - 3_000,
                service: "postgres".to_owned(),
                level: "warn".to_owned(),
                message: "checkpoint starting".to_owned(),
            },
        ])
        .unwrap();

    let app = build_router(state.clone());

    let unauth = app
        .clone()
        .oneshot(Request::get("/api/v1/logs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let ok = app
        .oneshot(
            Request::get("/api/v1/logs?range=1h&level=ERROR%2B&q=oauth")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let body = axum::body::to_bytes(ok.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    let logs = v["logs"].as_array().unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0]["service"], "passi-rust");
    assert_eq!(logs[0]["level"], "ERROR");

    state.store.prune_service_logs(now_ts, 2).unwrap();
    let stats = state.store.log_storage_stats(false, None).unwrap();
    assert_eq!(stats.total_rows, 2);

    let gz = gzip_ndjson(&[ServiceLogRow {
        id: 1,
        ts_ms: now_ms,
        service: "passi-rust".to_owned(),
        level: "INFO".to_owned(),
        message: "hello".to_owned(),
    }])
    .unwrap();
    assert!(gz.len() > 10 && gz[0] == 0x1f && gz[1] == 0x8b);

    let cfg = S3ArchiveConfig {
        endpoint: "http://passi-egress:8080".to_owned(),
        sign_host: Some("storage.googleapis.com".to_owned()),
        bucket: "passi-monitor-logs-165ca".to_owned(),
        region: "auto".to_owned(),
        access_key_id: "AKIAEXAMPLE".to_owned(),
        secret_access_key: "SECRETEXAMPLE".to_owned(),
        prefix: "logs/".to_owned(),
    };
    let h1 = sign_put_headers(
        &cfg,
        "http://passi-egress:8080/passi-monitor-logs-165ca/logs/2026/12/31.jsonl.gz",
        &gz,
        "20261231T120000Z",
    )
    .unwrap();
    let h2 = sign_put_headers(
        &cfg,
        "http://passi-egress:8080/passi-monitor-logs-165ca/logs/2026/12/31.jsonl.gz",
        &gz,
        "20261231T120000Z",
    )
    .unwrap();
    assert_eq!(h1.host, "storage.googleapis.com");
    assert_eq!(h1.authorization, h2.authorization);
    assert!(
        h1.authorization
            .starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261231/auto/s3/aws4_request")
    );
}
