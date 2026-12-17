//! Enrollment over server-authenticated TLS. The ONLY endpoint reachable without
//! a client certificate: it trades a one-time token and a CSR for a certificate.

use std::net::SocketAddr;

use multimate_audit::Outcome;
use multimate_proto::common::v1::{asset_identifier, AssetFacts, AssetKind};
use multimate_proto::enrollment::v1::enrollment_service_server::{
    EnrollmentService, EnrollmentServiceServer,
};
use multimate_proto::enrollment::v1::{ComponentKind, EnrollRequest, EnrollResponse};
use sha2::{Digest, Sha256};
use tonic::transport::{Server, ServerTlsConfig};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::audit;
use crate::ca::ServerTls;
use crate::state::AppState;

pub async fn serve(state: AppState, addr: SocketAddr, tls: ServerTls) -> anyhow::Result<()> {
    tracing::info!(%addr, "gRPC enrollment listening (server TLS)");
    Server::builder()
        .tls_config(ServerTlsConfig::new().identity(tls.identity))?
        .add_service(EnrollmentServiceServer::new(Enrollment { state }))
        .serve(addr)
        .await?;
    Ok(())
}

pub struct Enrollment {
    state: AppState,
}

fn denied(code: &str, msg: &str) -> Status {
    Status::unauthenticated(format!("{code}: {msg}"))
}

pub fn asset_kind_sql(kind: i32) -> &'static str {
    match AssetKind::try_from(kind).unwrap_or(AssetKind::Unspecified) {
        AssetKind::Server => "server",
        AssetKind::Workstation => "workstation",
        AssetKind::VirtualMachine => "virtual_machine",
        AssetKind::ContainerHost => "container_host",
        AssetKind::Router => "router",
        AssetKind::Switch => "switch",
        AssetKind::Firewall => "firewall",
        AssetKind::AccessPoint => "access_point",
        AssetKind::OtherNetwork => "other_network",
        AssetKind::Other | AssetKind::Unspecified => "other",
    }
}

pub fn identifier_kind_sql(kind: i32) -> Option<&'static str> {
    match asset_identifier::Kind::try_from(kind).ok()? {
        asset_identifier::Kind::Mac => Some("mac"),
        asset_identifier::Kind::Serial => Some("serial"),
        asset_identifier::Kind::MachineId => Some("machine_id"),
        asset_identifier::Kind::SysName => Some("sys_name"),
        asset_identifier::Kind::Unspecified => None,
    }
}

pub fn facts_attributes(f: &AssetFacts) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, v) in &f.attributes {
        m.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    for (k, v) in [
        ("os.name", &f.os_name),
        ("os.version", &f.os_version),
        ("host.arch", &f.architecture),
    ] {
        if !v.is_empty() {
            m.insert(k.into(), serde_json::Value::String(v.clone()));
        }
    }
    serde_json::Value::Object(m)
}

#[tonic::async_trait]
impl EnrollmentService for Enrollment {
    async fn enroll(
        &self,
        request: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        let peer = request
            .remote_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let req = request.into_inner();
        let pool = self.state.pool();
        let token_hash = Sha256::digest(req.token.as_bytes()).to_vec();
        let component = match ComponentKind::try_from(req.component) {
            Ok(ComponentKind::Agent) => "agent",
            Ok(ComponentKind::Collector) => "collector",
            _ => {
                return Err(Status::invalid_argument(
                    "MU-GEN-001: component is required",
                ))
            }
        };
        let facts = req.facts.unwrap_or_default();

        let internal = |e: anyhow::Error| {
            tracing::error!(error = %e, "enrollment failed");
            Status::internal("MU-GEN-005: internal error")
        };

        let mut tx = pool.begin().await.map_err(|e| internal(e.into()))?;
        // Lock the token row so two concurrent enrollments cannot both use it.
        let token: Option<(Uuid, Option<Uuid>, String)> = sqlx::query_as(
            "SELECT id, site_id, component::text FROM enrollment_token
             WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
             FOR UPDATE",
        )
        .bind(&token_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| internal(e.into()))?;

        let Some((token_id, site_id, token_component)) = token else {
            drop(tx);
            let _ = audit::append(
                pool,
                "anonymous",
                "enrollment.enroll",
                None,
                Outcome::Denied,
                serde_json::json!({ "peer": peer, "reason": "token invalid, used or expired" }),
            )
            .await;
            return Err(denied(
                "MU-ENR-001",
                "enrollment token invalid, used or expired",
            ));
        };
        if token_component != component {
            drop(tx);
            let _ = audit::append(
                pool,
                "anonymous",
                "enrollment.enroll",
                Some(&format!("enrollment_token:{token_id}")),
                Outcome::Denied,
                serde_json::json!({ "peer": peer, "reason": "component mismatch" }),
            )
            .await;
            return Err(denied(
                "MU-ENR-001",
                "token was issued for another component kind",
            ));
        }

        // Re-use an existing asset when a strong identifier matches (re-install).
        let mut asset_id: Option<Uuid> = None;
        for ident in &facts.identifiers {
            if let Some(kind) = identifier_kind_sql(ident.kind) {
                if kind == "mac" || ident.value.is_empty() {
                    continue; // MACs move between machines; not used for re-use.
                }
                let found: Option<(Uuid,)> = sqlx::query_as(
                    "SELECT i.asset_id FROM asset_identifier i JOIN asset a ON a.id = i.asset_id
                     WHERE i.kind = $1 AND i.value = $2 AND a.org_id = $3",
                )
                .bind(kind)
                .bind(&ident.value)
                .bind(self.state.inner.org_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| internal(e.into()))?;
                if let Some((id,)) = found {
                    asset_id = Some(id);
                    break;
                }
            }
        }
        let asset_id = match asset_id {
            Some(id) => id,
            None => {
                let id = Uuid::now_v7();
                let name = if facts.hostname.is_empty() {
                    format!("{component}-{id}")
                } else {
                    facts.hostname.clone()
                };
                let kind = if component == "collector" {
                    "other"
                } else {
                    asset_kind_sql(facts.kind)
                };
                let kind = if kind == "other" && component == "agent" {
                    "server"
                } else {
                    kind
                };
                sqlx::query(
                    "INSERT INTO asset (id, org_id, kind, name, hostname, site_id, source, lifecycle, attributes)
                     VALUES ($1, $2, $3::asset_kind, $4, $5, $6, $7::asset_source, 'active', $8)",
                )
                .bind(id)
                .bind(self.state.inner.org_id)
                .bind(kind)
                .bind(&name)
                .bind(if facts.hostname.is_empty() { None } else { Some(facts.hostname.clone()) })
                .bind(site_id)
                .bind(component)
                .bind(facts_attributes(&facts))
                .execute(&mut *tx)
                .await
                .map_err(|e| internal(e.into()))?;
                id
            }
        };
        for ident in &facts.identifiers {
            if let Some(kind) = identifier_kind_sql(ident.kind) {
                sqlx::query("INSERT INTO asset_identifier (asset_id, kind, value) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
                    .bind(asset_id)
                    .bind(kind)
                    .bind(&ident.value)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| internal(e.into()))?;
            }
        }

        let component_id = Uuid::now_v7();
        let issued = self
            .state
            .inner
            .ca
            .sign_component_csr(
                &req.csr_pem,
                &component_id.to_string(),
                multimate_pki::DEFAULT_COMPONENT_LIFETIME,
            )
            .map_err(|e| Status::invalid_argument(format!("MU-ENR-002: {e}")))?;

        sqlx::query(
            "INSERT INTO agent (id, kind, asset_id, version, cert_serial, cert_not_after)
             VALUES ($1, $2::component_kind, $3, $4, $5, $6)",
        )
        .bind(component_id)
        .bind(component)
        .bind(asset_id)
        .bind(&req.component_version)
        .bind(&issued.serial_hex)
        .bind(issued.not_after)
        .execute(&mut *tx)
        .await
        .map_err(|e| internal(e.into()))?;
        sqlx::query("UPDATE enrollment_token SET used_at = now(), used_by = $2 WHERE id = $1")
            .bind(token_id)
            .bind(component_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| internal(e.into()))?;
        sqlx::query("INSERT INTO outbox (id, topic, payload) VALUES ($1, 'agent.enrolled', $2)")
            .bind(Uuid::now_v7())
            .bind(serde_json::json!({ "agent_id": component_id, "asset_id": asset_id, "kind": component }))
            .execute(&mut *tx)
            .await
            .map_err(|e| internal(e.into()))?;
        audit::append_tx(
            &mut tx,
            &format!("{component}:{component_id}"),
            "enrollment.enroll",
            Some(&format!("asset:{asset_id}")),
            Outcome::Success,
            serde_json::json!({ "peer": peer, "token_id": token_id, "serial": issued.serial_hex }),
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(|e| internal(e.into()))?;

        tracing::info!(%component_id, %asset_id, component, "component enrolled");
        Ok(Response::new(EnrollResponse {
            component_id: component_id.to_string(),
            asset_id: asset_id.to_string(),
            certificate_pem: issued.certificate_pem,
            ca_chain_pem: self.state.inner.ca.certificate_pem().to_owned(),
            not_after: issued.not_after.unix_timestamp(),
        }))
    }
}
