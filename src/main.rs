use chrono::Utc;
use passi_monitor::{
    alerts,
    api::{AppState, PrevCounters, build_router},
    archive::{S3ArchiveConfig, archive_pending_days},
    auth::{McpOAuthConfig, OidcConfig, SessionKey, parse_admin_emails},
    models::LatestSnapshot,
    probes::{ProbeConfig, ProbeDeltaState, poll_databases},
    store::MonitorStore,
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let listen = std::env::var("PASSI_MONITOR_LISTEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "0.0.0.0:5096".to_owned());
    let db_path = PathBuf::from(
        std::env::var("PASSI_MONITOR_DB_PATH")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "/data/monitor.db".to_owned()),
    );
    let wwwroot = PathBuf::from(
        std::env::var("PASSI_MONITOR_WWWROOT")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "/app/public".to_owned()),
    );
    let ingest_token = std::env::var("PASSI_MONITOR_INGEST_TOKEN")
        .ok()
        .map(|v| v.trim().to_owned())
        .unwrap_or_default();
    let session_key = match std::env::var("PASSI_MONITOR_SESSION_SECRET")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    {
        Some(secret) => SessionKey::from_secret(&secret),
        None => SessionKey::generate_ephemeral(),
    };
    let admin_emails =
        parse_admin_emails(std::env::var("PASSI_MONITOR_ADMIN_EMAILS").ok().as_deref());
    let oidc = OidcConfig::from_environment();
    let mcp_oauth = McpOAuthConfig::from_environment();
    let store = MonitorStore::open(&db_path).expect("Failed to open monitor SQLite DB");
    let probe_cfg = ProbeConfig::from_environment();
    let http_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
        .build()
        .expect("Failed to build HTTP client");

    let state = AppState {
        store,
        session_key,
        admin_emails,
        ingest_token,
        oidc,
        mcp_oauth,
        wwwroot,
        latest: Arc::new(RwLock::new(LatestSnapshot::default())),
        prev: Arc::new(Mutex::new(PrevCounters::default())),
        probe_cfg,
        probe_delta: Arc::new(tokio::sync::Mutex::new(ProbeDeltaState::default())),
        http_client,
        s3_archive: S3ArchiveConfig::from_environment(),
    };

    // Background 30s database probe + hourly retention pruning
    let bg_state = state.clone();
    tokio::spawn(async move {
        let mut tick_count: u64 = 0;
        loop {
            let now_ts = Utc::now().timestamp();
            let db_sample = {
                let mut delta = bg_state.probe_delta.lock().await;
                poll_databases(&bg_state.probe_cfg, &mut delta, now_ts).await
            };
            if db_sample.pg_max_conn > 0 || db_sample.redis_mem_bytes > 0 {
                let _ = bg_state.store.insert_db_sample(&db_sample);
                alerts::evaluate_databases(&bg_state.store, &db_sample, now_ts);
                let mut latest = bg_state.latest.write().expect("latest lock poisoned");
                latest.databases = Some(db_sample);
            }
            if tick_count.is_multiple_of(120) {
                if let Some(cfg) = bg_state.s3_archive.as_ref() {
                    let _ = archive_pending_days(&bg_state.store, &bg_state.http_client, cfg).await;
                }
                let _ = bg_state.store.prune_expired(now_ts);
            }
            tick_count = tick_count.wrapping_add(1);
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let app = build_router(state);
    let listener = TcpListener::bind(&listen)
        .await
        .expect("Failed to bind listen address");
    eprintln!("passi-monitor listening on {listen}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("Server exited with error");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
