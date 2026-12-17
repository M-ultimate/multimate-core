//! Agent and collector services over mutual TLS.
//!
//! Identity comes from the client certificate only: CN = component id, and the
//! serial must be the one currently on record and not revoked. A revoked agent
//! is refused on its very next call.

use std::net::SocketAddr;

use multimate_audit::Outcome;
use multimate_proto::agent::v1::agent_service_server::{AgentService, AgentServiceServer};
use multimate_proto::agent::v1::{
    Ack, ActionCommand, ActionResult, CommandsRequest, HeartbeatRequest, HeartbeatResponse,
    InventoryReport, LogBatch, MetricBatch,
};
use multimate_proto::enrollment::v1::renewal_service_server::{
    RenewalService, RenewalServiceServer,
};
use multimate_proto::enrollment::v1::{RenewRequest, RenewResponse};
use time::{Duration, OffsetDateTime};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};
use uuid::Uuid;

use crate::audit;
use crate::ca::ServerTls;
use crate::grpc_enrollment::{facts_attributes, identifier_kind_sql};
use crate::state::AppState;

/// Renew when less than this remains on the certificate.
const RENEW_BEFORE: Duration = Duration::days(15);
const HEARTBEAT_SECONDS: u32 = 30;
const MAX_BATCH: usize = 5_000;

pub async fn serve(state: AppState, addr: SocketAddr, tls: ServerTls) -> anyhow::Result<()> {
    tracing::info!(%addr, "gRPC agents listening (mutual TLS)");
    Server::builder()
        .tls_config(
            ServerTlsConfig::new()
                .identity(tls.identity)
                .client_ca_root(tls.client_ca),
        )?
        .add_service(AgentServiceServer::new(Agents {
            state: state.clone(),
        }))
        .add_service(RenewalServiceServer::new(Renewal { state }))
        .serve(addr)
        .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub component_id: Uuid,
    pub asset_id: Uuid,
    pub kind: String,
    pub cert_not_after: OffsetDateTime,
}

/// Authenticates the caller from its TLS client certificate.
async fn authenticate<T>(state: &AppState, req: &Request<T>) -> Result<Identity, Status> {
    let certs = req
        .peer_certs()
        .ok_or_else(|| Status::unauthenticated("MU-AUTH-001: client certificate required"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| Status::unauthenticated("MU-AUTH-001: empty certificate chain"))?;
    let cn = multimate_pki::common_name_from_der(leaf.as_ref())
        .map_err(|_| Status::unauthenticated("MU-AUTH-001: unreadable certificate"))?;
    let serial = multimate_pki::serial_hex_from_der(leaf.as_ref())
        .map_err(|_| Status::unauthenticated("MU-AUTH-001: unreadable certificate"))?;
    let component_id = Uuid::parse_str(&cn)
        .map_err(|_| Status::unauthenticated("MU-AUTH-001: unknown identity"))?;

    let row: Option<(Uuid, String, String, String, OffsetDateTime, bool)> = sqlx::query_as(
        "SELECT g.asset_id, g.kind::text, g.status::text, g.cert_serial, g.cert_not_after,
                EXISTS (SELECT 1 FROM revoked_certificate r WHERE r.serial = $2)
         FROM agent g WHERE g.id = $1",
    )
    .bind(component_id)
    .bind(&serial)
    .fetch_optional(state.pool())
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "authenticate");
        Status::internal("MU-GEN-005: internal error")
    })?;

    match row {
        Some((asset_id, kind, status, current_serial, not_after, revoked))
            if status == "active" && current_serial == serial && !revoked =>
        {
            Ok(Identity {
                component_id,
                asset_id,
                kind,
                cert_not_after: not_after,
            })
        }
        Some(_) => {
            let _ = audit::append(state.pool(), &format!("agent:{component_id}"), "agent.authenticate", None,
                Outcome::Denied, serde_json::json!({ "serial": serial, "reason": "revoked or superseded certificate" })).await;
            Err(Status::permission_denied("MU-ENR-003: certificate revoked"))
        }
        None => Err(Status::unauthenticated("MU-AUTH-001: unknown identity")),
    }
}

fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "agent service");
    Status::internal("MU-GEN-005: internal error")
}

fn ts(t: Option<&prost_types::Timestamp>) -> OffsetDateTime {
    t.and_then(|t| {
        OffsetDateTime::from_unix_timestamp(t.seconds)
            .ok()
            .map(|d| d + Duration::nanoseconds(t.nanos.into()))
    })
    .unwrap_or_else(OffsetDateTime::now_utc)
}

pub struct Agents {
    state: AppState,
}

#[tonic::async_trait]
impl AgentService for Agents {
    async fn heartbeat(
        &self,
        request: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        let id = authenticate(&self.state, &request).await?;
        let req = request.into_inner();
        sqlx::query("UPDATE agent SET last_heartbeat = now(), version = $2 WHERE id = $1")
            .bind(id.component_id)
            .bind(&req.agent_version)
            .execute(self.state.pool())
            .await
            .map_err(internal)?;
        sqlx::query("UPDATE asset SET last_seen = now() WHERE id = $1")
            .bind(id.asset_id)
            .execute(self.state.pool())
            .await
            .map_err(internal)?;
        let now = OffsetDateTime::now_utc();
        Ok(Response::new(HeartbeatResponse {
            server_time: Some(prost_types::Timestamp {
                seconds: now.unix_timestamp(),
                nanos: 0,
            }),
            next_heartbeat_seconds: HEARTBEAT_SECONDS,
            renew_certificate: id.cert_not_after - now < RENEW_BEFORE,
        }))
    }

    async fn report_inventory(
        &self,
        request: Request<InventoryReport>,
    ) -> Result<Response<Ack>, Status> {
        let id = authenticate(&self.state, &request).await?;
        let report = request.into_inner();
        let facts = report.facts.unwrap_or_default();
        let mut tx = self.state.pool().begin().await.map_err(internal)?;
        sqlx::query(
            "UPDATE asset SET hostname = COALESCE(NULLIF($2, ''), hostname),
                    attributes = attributes || $3, last_seen = now()
             WHERE id = $1",
        )
        .bind(id.asset_id)
        .bind(&facts.hostname)
        .bind(facts_attributes(&facts))
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        for ident in &facts.identifiers {
            if let Some(kind) = identifier_kind_sql(ident.kind) {
                sqlx::query("INSERT INTO asset_identifier (asset_id, kind, value) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
                    .bind(id.asset_id)
                    .bind(kind)
                    .bind(&ident.value)
                    .execute(&mut *tx)
                    .await
                    .map_err(internal)?;
            }
        }
        for i in report.interfaces.iter().take(1024) {
            sqlx::query(
                "INSERT INTO network_interface (asset_id, if_index, name, mac, speed_bps, admin_up, oper_up, vlan_id, addresses, updated_at)
                 VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, 0), $6, $7, NULLIF($8, 0), $9, now())
                 ON CONFLICT (asset_id, if_index) DO UPDATE SET
                   name = EXCLUDED.name, mac = EXCLUDED.mac, speed_bps = EXCLUDED.speed_bps,
                   admin_up = EXCLUDED.admin_up, oper_up = EXCLUDED.oper_up, vlan_id = EXCLUDED.vlan_id,
                   addresses = EXCLUDED.addresses, updated_at = now()",
            )
            .bind(id.asset_id)
            .bind(i.if_index as i32)
            .bind(&i.name)
            .bind(&i.mac)
            .bind(i.speed_bps as i64)
            .bind(i.admin_up)
            .bind(i.oper_up)
            .bind(i.vlan_id as i32)
            .bind(&i.ip_addresses)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(Ack {}))
    }

    async fn push_metrics(
        &self,
        request: Request<Streaming<MetricBatch>>,
    ) -> Result<Response<Ack>, Status> {
        let id = authenticate(&self.state, &request).await?;
        let mut stream = request.into_inner();
        while let Some(batch) = stream.message().await? {
            for m in batch.metrics.iter().take(MAX_BATCH) {
                let labels: serde_json::Map<String, serde_json::Value> = m
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                    .collect();
                sqlx::query("INSERT INTO metric (time, asset_id, name, labels, value) VALUES ($1, $2, $3, $4, $5)")
                    .bind(ts(m.time.as_ref()))
                    .bind(id.asset_id)
                    .bind(&m.name)
                    .bind(serde_json::Value::Object(labels))
                    .bind(m.value)
                    .execute(self.state.pool())
                    .await
                    .map_err(internal)?;
            }
        }
        Ok(Response::new(Ack {}))
    }

    async fn push_logs(
        &self,
        request: Request<Streaming<LogBatch>>,
    ) -> Result<Response<Ack>, Status> {
        let id = authenticate(&self.state, &request).await?;
        let mut stream = request.into_inner();
        while let Some(batch) = stream.message().await? {
            for r in batch.records.iter().take(MAX_BATCH) {
                let attrs: serde_json::Map<String, serde_json::Value> = r
                    .attributes
                    .iter()
                    .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                    .collect();
                sqlx::query("INSERT INTO log_event (time, asset_id, source, severity, message, attrs) VALUES ($1, $2, $3, $4, $5, $6)")
                    .bind(ts(r.time.as_ref()))
                    .bind(id.asset_id)
                    .bind(&r.source)
                    .bind(r.severity as i16)
                    .bind(&r.message)
                    .bind(serde_json::Value::Object(attrs))
                    .execute(self.state.pool())
                    .await
                    .map_err(internal)?;
            }
        }
        Ok(Response::new(Ack {}))
    }

    type CommandsStream = ReceiverStream<Result<ActionCommand, Status>>;

    async fn commands(
        &self,
        request: Request<CommandsRequest>,
    ) -> Result<Response<Self::CommandsStream>, Status> {
        authenticate(&self.state, &request).await?;
        // Milestone M3: approved actions, signed by the server, are pushed here.
        Err(Status::unimplemented(
            "MU-GEN-006: actions arrive in milestone M3",
        ))
    }

    async fn report_action_result(
        &self,
        request: Request<ActionResult>,
    ) -> Result<Response<Ack>, Status> {
        authenticate(&self.state, &request).await?;
        Err(Status::unimplemented(
            "MU-GEN-006: actions arrive in milestone M3",
        ))
    }
}

pub struct Renewal {
    state: AppState,
}

#[tonic::async_trait]
impl RenewalService for Renewal {
    async fn renew(
        &self,
        request: Request<RenewRequest>,
    ) -> Result<Response<RenewResponse>, Status> {
        let id = authenticate(&self.state, &request).await?;
        let req = request.into_inner();
        let issued = self
            .state
            .inner
            .ca
            .sign_component_csr(
                &req.csr_pem,
                &id.component_id.to_string(),
                multimate_pki::DEFAULT_COMPONENT_LIFETIME,
            )
            .map_err(|e| Status::invalid_argument(format!("MU-ENR-002: {e}")))?;
        let mut tx = self.state.pool().begin().await.map_err(internal)?;
        sqlx::query("UPDATE agent SET cert_serial = $2, cert_not_after = $3 WHERE id = $1 AND status = 'active'")
            .bind(id.component_id)
            .bind(&issued.serial_hex)
            .bind(issued.not_after)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        audit::append_tx(
            &mut tx,
            &format!("{}:{}", id.kind, id.component_id),
            "certificate.renew",
            None,
            Outcome::Success,
            serde_json::json!({ "serial": issued.serial_hex }),
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(RenewResponse {
            certificate_pem: issued.certificate_pem,
            ca_chain_pem: self.state.inner.ca.certificate_pem().to_owned(),
            not_after: issued.not_after.unix_timestamp(),
        }))
    }
}
