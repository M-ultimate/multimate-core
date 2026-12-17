//! REST API (contracts/openapi/multimate.v1.yaml). v0.1 skeleton: the routes
//! needed by milestones M1 and M2; the rest answer MU-GEN-006.

use std::net::SocketAddr;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use multimate_audit::Outcome;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::audit;
use crate::auth::{self, Caller};
use crate::error::ApiError;
use crate::state::AppState;

type ApiResult<T> = Result<T, ApiError>;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/auth/login", post(login))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/assets", get(list_assets))
        .route("/v1/assets/{asset_id}", get(get_asset))
        .route("/v1/agents", get(list_agents))
        .route("/v1/agents/{agent_id}/revoke", post(revoke_agent))
        .route("/v1/enrollment-tokens", post(create_enrollment_token))
        .route("/v1/topology", get(topology))
        .route("/v1/audit", get(search_audit))
        .route("/v1/audit/verify", post(verify_audit))
        .fallback(not_implemented)
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn serve(state: AppState, addr: SocketAddr) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "REST API listening");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

async fn not_implemented() -> ApiError {
    ApiError::new(
        StatusCode::NOT_IMPLEMENTED,
        "MU-GEN-006",
        "Not implemented in this version",
    )
}

// ------------------------------------------------------------------ system

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "edition": "standard",
    }))
}

// ------------------------------------------------------------------ auth

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

async fn login(
    State(s): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<impl IntoResponse> {
    match auth::check_credentials(s.pool(), &req.username, &req.password).await? {
        Some(user_id) => {
            let (token, expires_at) = auth::create_session(s.pool(), user_id).await?;
            audit::append(
                s.pool(),
                &format!("user:{user_id}"),
                "auth.login",
                None,
                Outcome::Success,
                serde_json::json!({}),
            )
            .await?;
            Ok(Json(serde_json::json!({
                "token": token,
                "expires_at": rfc3339(expires_at),
                "mfa_required": false,
            })))
        }
        None => {
            audit::append(
                s.pool(),
                "anonymous",
                "auth.login",
                None,
                Outcome::Denied,
                serde_json::json!({ "username": req.username }),
            )
            .await?;
            Err(ApiError::unauthenticated())
        }
    }
}

async fn logout(State(s): State<AppState>, caller: Caller) -> ApiResult<StatusCode> {
    auth::revoke_session(s.pool(), &caller.token).await?;
    audit::append(
        s.pool(),
        &caller.actor(),
        "auth.logout",
        None,
        Outcome::Success,
        serde_json::json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ assets

#[derive(Deserialize)]
struct Page {
    cursor: Option<Uuid>,
    limit: Option<i64>,
    kind: Option<String>,
    q: Option<String>,
}

#[derive(Serialize)]
struct AssetOut {
    id: Uuid,
    kind: String,
    name: String,
    hostname: Option<String>,
    site_id: Option<Uuid>,
    owner_id: Option<Uuid>,
    criticality: i16,
    lifecycle: String,
    source: String,
    attributes: serde_json::Value,
    first_seen: String,
    last_seen: String,
}

const ASSET_COLUMNS: &str =
    "id, kind::text AS kind, name, hostname, site_id, owner_id, criticality,
    lifecycle::text AS lifecycle, source::text AS source, attributes, first_seen, last_seen";

fn asset_from_row(r: &sqlx::postgres::PgRow) -> AssetOut {
    AssetOut {
        id: r.get("id"),
        kind: r.get("kind"),
        name: r.get("name"),
        hostname: r.get("hostname"),
        site_id: r.get("site_id"),
        owner_id: r.get("owner_id"),
        criticality: r.get("criticality"),
        lifecycle: r.get("lifecycle"),
        source: r.get("source"),
        attributes: r.get("attributes"),
        first_seen: rfc3339(r.get("first_seen")),
        last_seen: rfc3339(r.get("last_seen")),
    }
}

async fn list_assets(
    State(s): State<AppState>,
    caller: Caller,
    Query(p): Query<Page>,
) -> ApiResult<Json<serde_json::Value>> {
    caller.require("asset.read")?;
    let limit = p.limit.unwrap_or(50).clamp(1, 500);
    // UUIDv7 ids sort by creation time: descending id = newest first.
    let rows = sqlx::query(&format!(
        "SELECT {ASSET_COLUMNS} FROM asset
         WHERE org_id = $1
           AND ($2::uuid IS NULL OR id < $2)
           AND ($3::text IS NULL OR kind::text = $3)
           AND ($4::text IS NULL OR name ILIKE '%' || $4 || '%' OR hostname ILIKE '%' || $4 || '%')
         ORDER BY id DESC LIMIT $5"
    ))
    .bind(s.inner.org_id)
    .bind(p.cursor)
    .bind(p.kind)
    .bind(p.q)
    .bind(limit + 1)
    .fetch_all(s.pool())
    .await?;
    let mut items: Vec<AssetOut> = rows.iter().map(asset_from_row).collect();
    let next = if items.len() as i64 > limit {
        items.truncate(limit as usize);
        items.last().map(|a| a.id)
    } else {
        None
    };
    Ok(Json(
        serde_json::json!({ "items": items, "next_cursor": next }),
    ))
}

async fn get_asset(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    caller.require("asset.read")?;
    let row = sqlx::query(&format!(
        "SELECT {ASSET_COLUMNS} FROM asset WHERE id = $1 AND org_id = $2"
    ))
    .bind(id)
    .bind(s.inner.org_id)
    .fetch_optional(s.pool())
    .await?
    .ok_or_else(ApiError::not_found)?;
    let ifaces = sqlx::query(
        "SELECT if_index, name, mac, speed_bps, oper_up, vlan_id FROM network_interface
         WHERE asset_id = $1 ORDER BY if_index",
    )
    .bind(id)
    .fetch_all(s.pool())
    .await?
    .iter()
    .map(|r| {
        serde_json::json!({
            "if_index": r.get::<i32, _>("if_index"),
            "name": r.get::<String, _>("name"),
            "mac": r.get::<Option<String>, _>("mac"),
            "speed_bps": r.get::<Option<i64>, _>("speed_bps"),
            "oper_up": r.get::<Option<bool>, _>("oper_up"),
            "vlan_id": r.get::<Option<i32>, _>("vlan_id"),
        })
    })
    .collect::<Vec<_>>();
    let mut out = serde_json::to_value(asset_from_row(&row)).map_err(anyhow::Error::from)?;
    out["interfaces"] = serde_json::Value::Array(ifaces);
    out["relations"] = serde_json::Value::Array(relations_of(&s, Some(id)).await?);
    Ok(Json(out))
}

async fn relations_of(s: &AppState, asset: Option<Uuid>) -> ApiResult<Vec<serde_json::Value>> {
    let rows = sqlx::query(
        "SELECT r.src, r.dst, r.kind, r.source, r.observed_at FROM asset_relation r
         JOIN asset a ON a.id = r.src
         WHERE a.org_id = $1 AND ($2::uuid IS NULL OR r.src = $2 OR r.dst = $2)",
    )
    .bind(s.inner.org_id)
    .bind(asset)
    .fetch_all(s.pool())
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "src": r.get::<Uuid, _>("src"),
                "dst": r.get::<Uuid, _>("dst"),
                "kind": r.get::<String, _>("kind"),
                "source": r.get::<String, _>("source"),
                "observed_at": rfc3339(r.get("observed_at")),
            })
        })
        .collect())
}

async fn topology(State(s): State<AppState>, caller: Caller) -> ApiResult<Json<serde_json::Value>> {
    caller.require("topology.read")?;
    let rows = sqlx::query(&format!(
        "SELECT {ASSET_COLUMNS} FROM asset WHERE org_id = $1 AND lifecycle <> 'retired' ORDER BY name"
    ))
    .bind(s.inner.org_id)
    .fetch_all(s.pool())
    .await?;
    let nodes: Vec<AssetOut> = rows.iter().map(asset_from_row).collect();
    Ok(Json(
        serde_json::json!({ "nodes": nodes, "edges": relations_of(&s, None).await? }),
    ))
}

// ------------------------------------------------------------------ agents & enrollment

async fn list_agents(
    State(s): State<AppState>,
    caller: Caller,
) -> ApiResult<Json<serde_json::Value>> {
    caller.require("agent.read")?;
    let rows = sqlx::query(
        "SELECT g.id, g.kind::text AS kind, g.asset_id, g.version, g.status::text AS status,
                g.last_heartbeat, g.cert_not_after
         FROM agent g JOIN asset a ON a.id = g.asset_id
         WHERE a.org_id = $1 ORDER BY g.id DESC LIMIT 500",
    )
    .bind(s.inner.org_id)
    .fetch_all(s.pool())
    .await?;
    let now = OffsetDateTime::now_utc();
    let items: Vec<_> = rows
        .iter()
        .map(|r| {
            let hb: Option<OffsetDateTime> = r.get("last_heartbeat");
            let status: String = r.get("status");
            let shown = if status == "revoked" {
                "revoked"
            } else if hb.is_some_and(|t| now - t < Duration::seconds(90)) {
                "online"
            } else {
                "offline"
            };
            serde_json::json!({
                "id": r.get::<Uuid, _>("id"),
                "kind": r.get::<String, _>("kind"),
                "asset_id": r.get::<Uuid, _>("asset_id"),
                "version": r.get::<Option<String>, _>("version"),
                "status": shown,
                "last_heartbeat": hb.map(rfc3339),
                "cert_not_after": rfc3339(r.get("cert_not_after")),
            })
        })
        .collect();
    Ok(Json(
        serde_json::json!({ "items": items, "next_cursor": null }),
    ))
}

#[derive(Deserialize)]
struct Justification {
    reason: String,
}

async fn revoke_agent(
    State(s): State<AppState>,
    caller: Caller,
    Path(agent_id): Path<Uuid>,
    Json(j): Json<Justification>,
) -> ApiResult<StatusCode> {
    caller.require("agent.revoke")?;
    if j.reason.trim().len() < 5 {
        return Err(ApiError::invalid("reason must have at least 5 characters"));
    }
    let mut tx = s.pool().begin().await?;
    let serial: Option<(String,)> = sqlx::query_as(
        "UPDATE agent SET status = 'revoked', revoked_at = now(), revoke_reason = $2
         WHERE id = $1 AND status = 'active' RETURNING cert_serial",
    )
    .bind(agent_id)
    .bind(&j.reason)
    .fetch_optional(&mut *tx)
    .await?;
    let (serial,) = serial.ok_or_else(ApiError::not_found)?;
    sqlx::query(
        "INSERT INTO revoked_certificate (serial, reason) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(&serial)
    .bind(&j.reason)
    .execute(&mut *tx)
    .await?;
    audit::append_tx(
        &mut tx,
        &caller.actor(),
        "agent.revoke",
        Some(&format!("agent:{agent_id}")),
        Outcome::Success,
        serde_json::json!({ "reason": j.reason, "serial": serial }),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct TokenCreate {
    component: String,
    site_id: Option<Uuid>,
    ttl_seconds: Option<i64>,
}

async fn create_enrollment_token(
    State(s): State<AppState>,
    caller: Caller,
    Json(req): Json<TokenCreate>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    caller.require("enrollment.create")?;
    if !matches!(req.component.as_str(), "agent" | "collector") {
        return Err(ApiError::invalid(
            "component must be 'agent' or 'collector'",
        ));
    }
    let ttl = req.ttl_seconds.unwrap_or(86_400);
    if !(300..=86_400).contains(&ttl) {
        return Err(ApiError::invalid(
            "ttl_seconds must be between 300 and 86400",
        ));
    }
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = format!(
        "mue_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    );
    let id = Uuid::now_v7();
    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(ttl);

    let mut tx = s.pool().begin().await?;
    sqlx::query(
        "INSERT INTO enrollment_token (id, token_hash, component, site_id, created_by, expires_at)
         VALUES ($1, $2, $3::component_kind, $4, $5, $6)",
    )
    .bind(id)
    .bind(Sha256::digest(token.as_bytes()).to_vec())
    .bind(&req.component)
    .bind(req.site_id)
    .bind(caller.user_id)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    // The raw token is never written to the audit log.
    audit::append_tx(
        &mut tx,
        &caller.actor(),
        "enrollment.token.create",
        Some(&format!("enrollment_token:{id}")),
        Outcome::Success,
        serde_json::json!({ "component": req.component, "ttl_seconds": ttl }),
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": id,
            "token": token,
            "ca_fingerprint_sha256": s.inner.ca.fingerprint_sha256().map_err(anyhow::Error::from)?,
            "ca_certificate_pem": s.inner.ca.certificate_pem(),
            "expires_at": rfc3339(expires_at),
        })),
    ))
}

// ------------------------------------------------------------------ audit

#[derive(Deserialize)]
struct AuditQuery {
    cursor: Option<i64>,
    limit: Option<i64>,
    actor: Option<String>,
    action: Option<String>,
}

async fn search_audit(
    State(s): State<AppState>,
    caller: Caller,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    caller.require("audit.read")?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let rows = sqlx::query(
        "SELECT seq, ts, actor, action, target, outcome, details, prev_hash, hash FROM audit_log
         WHERE ($1::bigint IS NULL OR seq < $1)
           AND ($2::text IS NULL OR actor = $2)
           AND ($3::text IS NULL OR action LIKE $3 || '%')
         ORDER BY seq DESC LIMIT $4",
    )
    .bind(q.cursor)
    .bind(q.actor)
    .bind(q.action)
    .bind(limit + 1)
    .fetch_all(s.pool())
    .await?;
    let mut items: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "seq": r.get::<i64, _>("seq"),
                "ts": r.get::<String, _>("ts"),
                "actor": r.get::<String, _>("actor"),
                "action": r.get::<String, _>("action"),
                "target": r.get::<Option<String>, _>("target"),
                "outcome": r.get::<String, _>("outcome"),
                "details": r.get::<serde_json::Value, _>("details"),
                "prev_hash": hex::encode(r.get::<Vec<u8>, _>("prev_hash")),
                "hash": hex::encode(r.get::<Vec<u8>, _>("hash")),
            })
        })
        .collect();
    let next = if items.len() as i64 > limit {
        items.truncate(limit as usize);
        items.last().and_then(|v| v["seq"].as_i64())
    } else {
        None
    };
    Ok(Json(
        serde_json::json!({ "items": items, "next_cursor": next.map(|n| n.to_string()) }),
    ))
}

async fn verify_audit(
    State(s): State<AppState>,
    caller: Caller,
) -> ApiResult<Json<audit::Verification>> {
    caller.require("audit.verify")?;
    let v = audit::verify(s.pool()).await?;
    audit::append(
        s.pool(),
        &caller.actor(),
        "audit.verify",
        None,
        if v.valid {
            Outcome::Success
        } else {
            Outcome::Error
        },
        serde_json::json!({ "checked": v.checked, "valid": v.valid }),
    )
    .await?;
    Ok(Json(v))
}

pub fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}
