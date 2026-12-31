//! Read-only Streamable HTTP JSON-RPC 2.0 MCP server at `POST /mcp`, protected by
//! Passi OIDC RS256 Bearer JWTs with RFC 9728 Protected Resource Metadata discovery.

use crate::{api::AppState, auth::McpAuthError};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
pub struct JsonRpcRequest {
    #[allow(dead_code)]
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

fn rpc_ok(id: Value, result: Value) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        })),
    )
        .into_response()
}

fn rpc_err(id: Value, code: i64, message: &str) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
            }
        })),
    )
        .into_response()
}

fn tool_text(payload: Value, is_error: bool) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned())
            }
        ],
        "isError": is_error
    })
}

pub async fn protected_resource_metadata(State(state): State<AppState>) -> Response {
    let Some(cfg) = state.mcp_oauth.as_ref() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "MCP OAuth is not configured" })),
        )
            .into_response();
    };
    let mut resp = (StatusCode::OK, Json(cfg.protected_resource_metadata())).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn authorize_mcp(state: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    let Some(cfg) = state.mcp_oauth.as_ref() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "MCP OAuth is not configured" })),
        )
            .into_response());
    };
    match cfg.verify_bearer(headers).await {
        Ok(email) => Ok(email),
        Err(McpAuthError::Unauthorized) => {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Authentication required" })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&cfg.www_authenticate_header()) {
                resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
            }
            Err(resp)
        }
        Err(McpAuthError::Forbidden) => Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Account is not authorized for passi-monitor MCP" })),
        )
            .into_response()),
    }
}

pub async fn mcp_method_not_allowed(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = authorize_mcp(&state, &headers).await {
        return resp;
    }
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        Json(json!({ "error": "Use POST /mcp for JSON-RPC requests" })),
    )
        .into_response()
}

pub async fn mcp_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    let _email = match authorize_mcp(&state, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };

    if req.method == "notifications/initialized" {
        return StatusCode::ACCEPTED.into_response();
    }

    let id = req.id.unwrap_or(Value::Null);
    match req.method.as_str() {
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "passi-monitor",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "Read-only observability MCP for passi.cloud: query container/systemd logs, host and database metrics, active/recent incidents, time-series history, and secrets audit entries."
            }),
        ),
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = handle_tool_call(&state, name, &args);
            rpc_ok(id, result)
        }
        _ => rpc_err(id, -32601, "Method not found"),
    }
}

fn readonly_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn tool_definitions() -> Value {
    let ro = readonly_annotations();
    json!([
        {
            "name": "query_logs",
            "description": "Search and filter container and systemd service logs collected by passi-monitor (e.g. postgres, passi-rust, openidc-rust, haproxy, finance-app).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": { "type": "string", "description": "Optional service/container name (e.g. postgres). Omit or 'all' for all services." },
                    "level": { "type": "string", "enum": ["all", "DEBUG", "INFO", "WARN", "ERROR", "CRIT", "WARN+", "ERROR+"], "description": "Optional severity filter (WARN+ matches WARN/ERROR/CRIT; ERROR+ matches ERROR/CRIT)." },
                    "range": { "type": "string", "enum": ["1h", "6h", "24h", "7d"], "default": "1h", "description": "Time window looking back from now." },
                    "q": { "type": "string", "description": "Optional case-insensitive substring match against message or service." },
                    "before_id": { "type": "integer", "description": "Optional pagination cursor: return rows with id < before_id." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100, "description": "Maximum log rows to return (newest first)." }
                },
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "list_log_services",
            "description": "List all distinct services present in passi-monitor logs along with SQLite log storage and S3/R2 archive statistics.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "get_overview",
            "description": "Get the latest live snapshot of passi.cloud: host CPU/RAM/disk/network, container states/health/OOM/restarts, PostgreSQL & Redis stats, HAProxy backends, WireGuard peers, infra pull status, failed systemd units, disk forecast, and active incidents.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "list_incidents",
            "description": "List active and recently resolved monitoring incidents.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "active_only": { "type": "boolean", "default": false, "description": "If true, return only unresolved incidents." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "get_history",
            "description": "Query time-series metric rollups for host, containers, databases (PostgreSQL + Redis), or security (HTTP 2xx/4xx/5xx, SSH failures, WireGuard, failed units).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "metric": { "type": "string", "enum": ["host", "containers", "databases", "security"] },
                    "range": { "type": "string", "enum": ["1h", "6h", "24h", "7d", "30d", "90d"], "default": "1h" },
                    "container": { "type": "string", "description": "Optional container name filter when metric is 'containers'." }
                },
                "required": ["metric"],
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "list_secrets_audit",
            "description": "List recent passi-secrets audit log entries synced into passi-monitor (metadata only, never secret values).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 50 }
                },
                "additionalProperties": false
            },
            "annotations": ro
        }
    ])
}

fn handle_tool_call(state: &AppState, name: &str, args: &Value) -> Value {
    let now_ts = Utc::now().timestamp();
    match name {
        "query_logs" => {
            let range = args.get("range").and_then(Value::as_str).unwrap_or("1h");
            let service = args.get("service").and_then(Value::as_str);
            let level = args.get("level").and_then(Value::as_str);
            let q = args.get("q").and_then(Value::as_str);
            let before_id = args.get("before_id").and_then(Value::as_i64);
            let limit = args
                .get("limit")
                .and_then(Value::as_i64)
                .unwrap_or(100)
                .clamp(1, 500);
            let span =
                crate::store::range_to_secs(range).min(crate::store::LOG_RETENTION_DAYS * 86400);
            let since_ms = (now_ts - span) * 1000;
            match state
                .store
                .query_service_logs(since_ms, service, level, q, before_id, limit)
            {
                Ok(logs) => {
                    let services = state.store.list_log_services().unwrap_or_default();
                    let count = logs.len();
                    tool_text(
                        json!({
                            "range": range,
                            "count": count,
                            "logs": logs,
                            "services": services,
                        }),
                        false,
                    )
                }
                Err(err) => tool_text(json!({ "error": err }), true),
            }
        }
        "list_log_services" => {
            let services = match state.store.list_log_services() {
                Ok(v) => v,
                Err(err) => return tool_text(json!({ "error": err }), true),
            };
            let stats = state
                .store
                .log_storage_stats(
                    state.s3_archive.is_some(),
                    state.s3_archive.as_ref().map(|c| c.bucket.clone()),
                )
                .ok();
            tool_text(
                json!({
                    "services": services,
                    "stats": stats,
                }),
                false,
            )
        }
        "get_overview" => {
            let mut snapshot = state.latest.read().expect("latest lock poisoned").clone();
            if snapshot.databases.is_none() {
                snapshot.databases = state.store.latest_db_sample();
            }
            let forecast = state.store.compute_disk_forecast(now_ts);
            let incidents = state.store.list_incidents(100).unwrap_or_default();
            let active_incidents: Vec<_> = incidents
                .into_iter()
                .filter(|i| i.resolved_at.is_none())
                .collect();
            tool_text(
                json!({
                    "now": now_ts,
                    "snapshot": snapshot,
                    "disk_forecast": forecast,
                    "active_incidents": active_incidents,
                    "active_incident_count": active_incidents.len(),
                }),
                false,
            )
        }
        "list_incidents" => {
            let active_only = args
                .get("active_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let limit = args
                .get("limit")
                .and_then(Value::as_i64)
                .unwrap_or(50)
                .clamp(1, 200);
            match state.store.list_incidents(limit) {
                Ok(mut incidents) => {
                    if active_only {
                        incidents.retain(|i| i.resolved_at.is_none());
                    }
                    let count = incidents.len();
                    tool_text(
                        json!({
                            "count": count,
                            "incidents": incidents,
                        }),
                        false,
                    )
                }
                Err(err) => tool_text(json!({ "error": err }), true),
            }
        }
        "get_history" => {
            let Some(metric) = args.get("metric").and_then(Value::as_str) else {
                return tool_text(
                    json!({ "error": "Missing required argument: metric" }),
                    true,
                );
            };
            let range = args.get("range").and_then(Value::as_str).unwrap_or("1h");
            match metric {
                "host" => match state.store.query_host_history(range, now_ts) {
                    Ok(points) => tool_text(
                        json!({ "metric": "host", "range": range, "points": points }),
                        false,
                    ),
                    Err(err) => tool_text(json!({ "error": err }), true),
                },
                "containers" => {
                    let container = args.get("container").and_then(Value::as_str);
                    match state
                        .store
                        .query_container_history(range, container, now_ts)
                    {
                        Ok(points) => tool_text(
                            json!({
                                "metric": "containers",
                                "range": range,
                                "container": container,
                                "points": points,
                            }),
                            false,
                        ),
                        Err(err) => tool_text(json!({ "error": err }), true),
                    }
                }
                "databases" => match state.store.query_db_history(range, now_ts) {
                    Ok(points) => tool_text(
                        json!({ "metric": "databases", "range": range, "points": points }),
                        false,
                    ),
                    Err(err) => tool_text(json!({ "error": err }), true),
                },
                "security" => match state.store.query_security_history(range, now_ts) {
                    Ok(points) => tool_text(
                        json!({ "metric": "security", "range": range, "points": points }),
                        false,
                    ),
                    Err(err) => tool_text(json!({ "error": err }), true),
                },
                other => tool_text(
                    json!({ "error": format!("Unsupported metric '{other}'; expected host, containers, databases, or security") }),
                    true,
                ),
            }
        }
        "list_secrets_audit" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_i64)
                .unwrap_or(50)
                .clamp(1, 100);
            match state.store.list_secrets_audit(limit) {
                Ok(rows) => {
                    let count = rows.len();
                    tool_text(json!({ "count": count, "rows": rows }), false)
                }
                Err(err) => tool_text(json!({ "error": err }), true),
            }
        }
        _ => tool_text(json!({ "error": format!("Unknown tool: {name}") }), true),
    }
}
