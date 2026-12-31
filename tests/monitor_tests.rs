use axum::{
    Json, Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use passi_monitor::{
    api::{AppState, PrevCounters, build_router},
    archive::{S3ArchiveConfig, gzip_ndjson, sign_put_headers},
    auth::{McpOAuthConfig, SessionKey, SessionUser, make_session_cookie, parse_admin_emails},
    models::{
        ContainerRawMetric, HostIngestPayload, HostRawMetrics, IngestLogEntry, LatestSnapshot,
        OsUpdateStatus, SecretsAuditRow, ServiceLogRow,
    },
    probes::{ProbeConfig, ProbeDeltaState, parse_haproxy_csv, parse_redis_info},
    store::MonitorStore,
};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    process::Command,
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
        mcp_oauth: None,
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
        os_updates: None,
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

    // OS reboot required opens and resolves incident
    passi_monitor::alerts::evaluate_os_updates(
        &state.store,
        Some(&OsUpdateStatus {
            kernel: "7.0.0-1021-gcp".to_owned(),
            reboot_required: true,
            pending_updates: 0,
            security_updates: 0,
            reboot_pkgs: vec!["linux-base".to_owned()],
        }),
        now_ts,
    );
    let incs = state.store.list_incidents(20).unwrap();
    assert!(
        incs.iter()
            .any(|i| i.rule_key == "os_reboot_required" && i.resolved_at.is_none())
    );
    passi_monitor::alerts::evaluate_os_updates(
        &state.store,
        Some(&OsUpdateStatus {
            kernel: "7.0.0-1022-gcp".to_owned(),
            reboot_required: false,
            pending_updates: 0,
            security_updates: 0,
            reboot_pkgs: vec![],
        }),
        now_ts + 60,
    );
    let incs2 = state.store.list_incidents(20).unwrap();
    assert!(
        incs2
            .iter()
            .any(|i| i.rule_key == "os_reboot_required" && i.resolved_at.is_some())
    );
}

fn read_der_tlv(data: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = data[0];
    let first_len = data[1];
    let (len, hdr_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let num_bytes = (first_len & 0x7f) as usize;
        let mut len = 0usize;
        for &b in &data[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    (tag, &data[hdr_len..hdr_len + len], &data[hdr_len + len..])
}

fn extract_rsa_spki_n_e(spki_der: &[u8]) -> (String, String) {
    let (tag, spki_body, _) = read_der_tlv(spki_der);
    assert_eq!(tag, 0x30, "outer SPKI must be SEQUENCE");
    let (alg_tag, _, rest) = read_der_tlv(spki_body);
    assert_eq!(alg_tag, 0x30, "AlgorithmIdentifier must be SEQUENCE");
    let (bit_tag, bit_body, _) = read_der_tlv(rest);
    assert_eq!(bit_tag, 0x03, "subjectPublicKey must be BIT STRING");
    assert_eq!(bit_body[0], 0x00, "unused bits must be 0");
    let (rsa_tag, rsa_body, _) = read_der_tlv(&bit_body[1..]);
    assert_eq!(rsa_tag, 0x30, "RSAPublicKey must be SEQUENCE");
    let (n_tag, n_bytes, rest2) = read_der_tlv(rsa_body);
    assert_eq!(n_tag, 0x02, "modulus must be INTEGER");
    let (e_tag, e_bytes, _) = read_der_tlv(rest2);
    assert_eq!(e_tag, 0x02, "exponent must be INTEGER");
    let n_trimmed = n_bytes.strip_prefix(&[0x00]).unwrap_or(n_bytes);
    let e_trimmed = e_bytes.strip_prefix(&[0x00]).unwrap_or(e_bytes);
    (
        URL_SAFE_NO_PAD.encode(n_trimmed),
        URL_SAFE_NO_PAD.encode(e_trimmed),
    )
}

fn resolve_openssl_bin() -> &'static str {
    if Command::new("openssl").arg("version").output().is_ok() {
        return "openssl";
    }
    for candidate in [
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
    ] {
        if std::path::Path::new(candidate).exists() {
            return candidate;
        }
    }
    "openssl"
}

fn generate_ephemeral_rsa_keypair() -> (Vec<u8>, String, String) {
    let openssl = resolve_openssl_bin();
    let keygen = Command::new(openssl)
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("openssl genpkey must succeed");
    assert!(
        keygen.status.success(),
        "openssl genpkey failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let priv_pem = keygen.stdout;

    let mut pub_cmd = Command::new(openssl)
        .args(["pkey", "-pubout", "-outform", "DER"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("openssl pkey spawn must succeed");
    {
        use std::io::Write;
        pub_cmd
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&priv_pem)
            .unwrap();
    }
    let pub_out = pub_cmd.wait_with_output().unwrap();
    assert!(
        pub_out.status.success(),
        "openssl pkey failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let (n, e) = extract_rsa_spki_n_e(&pub_out.stdout);
    (priv_pem, n, e)
}

fn sign_test_jwt(priv_pem: &[u8], kid: &str, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_owned());
    let key = EncodingKey::from_rsa_pem(priv_pem).expect("valid RSA PEM");
    encode(&header, claims, &key).expect("JWT encode succeeds")
}

#[tokio::test]
async fn mcp_oauth_metadata_jwt_validation_and_tools() {
    let (priv_pem, n, e) = generate_ephemeral_rsa_keypair();
    let jwks_doc = json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": "test-kid-1",
            "n": n,
            "e": e
        }]
    });

    let jwks_app = Router::new().route(
        "/openidc/.well-known/jwks",
        get({
            let jwks_doc = jwks_doc.clone();
            move || {
                let doc = jwks_doc.clone();
                async move { Json(doc) }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = listener.local_addr().unwrap();
    let jwks_task = tokio::spawn(async move {
        let _ = axum::serve(listener, jwks_app).await;
    });

    let issuer = "https://passi.cloud/openidc";
    let public_url = "https://monitor.passi.cloud";
    let resource = "https://monitor.passi.cloud/mcp";
    let jwks_uri = format!("http://{jwks_addr}/openidc/.well-known/jwks");

    let (mut state, _dir) = test_state();
    state.mcp_oauth = Some(McpOAuthConfig::new(
        issuer,
        jwks_uri,
        public_url,
        resource,
        parse_admin_emails(Some("admin@passi.cloud")),
    ));

    // Seed host/container/audit/incident/log data
    let now_ts = Utc::now().timestamp();
    let now_ms = now_ts * 1000;
    state
        .store
        .insert_service_logs(&[
            IngestLogEntry {
                ts_ms: now_ms - 5_000,
                service: "postgres".to_owned(),
                level: "WARN".to_owned(),
                message: "collation version mismatch on template1".to_owned(),
            },
            IngestLogEntry {
                ts_ms: now_ms - 4_000,
                service: "passi-rust".to_owned(),
                level: "INFO".to_owned(),
                message: "health ok".to_owned(),
            },
        ])
        .unwrap();

    let app = build_router(state.clone());

    // Ingest two host samples to populate overview, history, audit, and incidents
    let p1 = sample_payload(now_ts - 60, 1000, 9000, 1_000_000, 0, 0);
    let p2 = sample_payload(now_ts - 30, 1500, 9500, 4_000_000, 1, 1);
    for p in [&p1, &p2] {
        let res = app
            .clone()
            .oneshot(
                Request::post("/internal/v1/ingest")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer test-ingest-token-xyz")
                    .body(Body::from(serde_json::to_vec(p).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    // 1. Protected resource metadata at both RFC 9728 paths
    for meta_path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let res = app
            .clone()
            .oneshot(Request::get(meta_path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let meta: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(meta["resource"], resource);
        assert_eq!(meta["authorization_servers"], json!([issuer]));
        assert_eq!(meta["bearer_methods_supported"], json!(["header"]));
    }

    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    }))
    .unwrap();

    // 2. Unauthenticated POST /mcp returns 401 + WWW-Authenticate
    let unauth = app
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(init_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let www_auth = unauth
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        www_auth.contains("https://monitor.passi.cloud/.well-known/oauth-protected-resource/mcp"),
        "unexpected WWW-Authenticate: {www_auth}"
    );

    // 3. Browser session cookie alone is rejected on /mcp
    let admin_cookie = make_session_cookie(
        &state.session_key,
        &SessionUser {
            email: "admin@passi.cloud".to_owned(),
            exp: now_ts + 3600,
        },
        false,
    );
    let cookie_only = app
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::from(init_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cookie_only.status(), StatusCode::UNAUTHORIZED);

    let make_claims = |email: &str, aud: &str, iss: &str, scope: &str, exp: i64| {
        json!({
            "sub": email,
            "email": email,
            "iss": iss,
            "aud": aud,
            "scope": scope,
            "client_id": "mcp_testclient",
            "jti": "jti-123",
            "iat": now_ts - 10,
            "exp": exp
        })
    };

    // 4. Non-admin email returns 403 Forbidden
    let non_admin_jwt = sign_test_jwt(
        &priv_pem,
        "test-kid-1",
        &make_claims(
            "other@example.com",
            resource,
            issuer,
            "openid email",
            now_ts + 600,
        ),
    );
    let forbidden = app
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {non_admin_jwt}"))
                .body(Body::from(init_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // 5. Invalid aud, iss, scope, exp, or kid return 401 Unauthorized
    let bad_tokens = [
        sign_test_jwt(
            &priv_pem,
            "test-kid-1",
            &make_claims(
                "admin@passi.cloud",
                "https://finance.passi.cloud/mcp",
                issuer,
                "openid email",
                now_ts + 600,
            ),
        ),
        sign_test_jwt(
            &priv_pem,
            "test-kid-1",
            &make_claims(
                "admin@passi.cloud",
                resource,
                "https://evil.example/openidc",
                "openid email",
                now_ts + 600,
            ),
        ),
        sign_test_jwt(
            &priv_pem,
            "test-kid-1",
            &make_claims(
                "admin@passi.cloud",
                resource,
                issuer,
                "openid profile",
                now_ts + 600,
            ),
        ),
        sign_test_jwt(
            &priv_pem,
            "test-kid-1",
            &make_claims(
                "admin@passi.cloud",
                resource,
                issuer,
                "openid email",
                now_ts - 120,
            ),
        ),
        sign_test_jwt(
            &priv_pem,
            "unknown-kid",
            &make_claims(
                "admin@passi.cloud",
                resource,
                issuer,
                "openid email",
                now_ts + 600,
            ),
        ),
    ];
    for tok in bad_tokens {
        let res = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .body(Body::from(init_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    // 6. Valid admin RS256 token succeeds for initialize, notifications/initialized, tools/list, and all 6 tools
    let admin_jwt = sign_test_jwt(
        &priv_pem,
        "test-kid-1",
        &make_claims(
            "admin@passi.cloud",
            resource,
            issuer,
            "openid email",
            now_ts + 600,
        ),
    );
    let auth_hdr = format!("Bearer {admin_jwt}");

    let init_res = app
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(init_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let init_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(init_res.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(init_json["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_json["result"]["serverInfo"]["name"], "passi-monitor");

    let notif_res = app
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(notif_res.status(), StatusCode::ACCEPTED);

    let list_res = app
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/list",
                        "params": {}
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(list_res.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let tools = list_json["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 6);
    assert!(
        tools
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"] == true)
    );

    let call_tool = |id: i64, name: &str, arguments: Value| {
        let app = app.clone();
        let auth_hdr = auth_hdr.clone();
        let payload = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
        .unwrap();
        async move {
            let res = app
                .oneshot(
                    Request::post("/mcp")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::AUTHORIZATION, auth_hdr)
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let body = axum::body::to_bytes(res.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let rpc: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(rpc["result"]["isError"], false, "tool error: {rpc}");
            let text = rpc["result"]["content"][0]["text"].as_str().unwrap();
            serde_json::from_str::<Value>(text).unwrap()
        }
    };

    let logs_out = call_tool(
        3,
        "query_logs",
        json!({ "service": "postgres", "level": "WARN+", "range": "1h" }),
    )
    .await;
    assert_eq!(logs_out["count"], 1);
    assert_eq!(logs_out["logs"][0]["service"], "postgres");

    let svcs_out = call_tool(4, "list_log_services", json!({})).await;
    assert_eq!(svcs_out["services"], json!(["passi-rust", "postgres"]));
    assert_eq!(svcs_out["stats"]["total_rows"], 2);

    let overview_out = call_tool(5, "get_overview", json!({})).await;
    assert!(overview_out["snapshot"]["host"].is_object());
    assert_eq!(
        overview_out["snapshot"]["containers"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let inc_out = call_tool(6, "list_incidents", json!({ "active_only": false })).await;
    assert!(inc_out["count"].as_u64().unwrap() >= 2);

    let hist_out = call_tool(7, "get_history", json!({ "metric": "host", "range": "1h" })).await;
    assert_eq!(hist_out["metric"], "host");
    assert_eq!(hist_out["points"].as_array().unwrap().len(), 2);

    let audit_out = call_tool(8, "list_secrets_audit", json!({ "limit": 10 })).await;
    assert_eq!(audit_out["count"], 1);
    assert_eq!(audit_out["rows"][0]["action"], "rotate_pg_password");

    jwks_task.abort();
}
