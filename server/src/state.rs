use std::path::PathBuf;
use std::sync::Arc;

use multimate_pki::CertificateAuthority;
use sqlx::PgPool;
use uuid::Uuid;

/// Shared server state. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<Inner>,
}

pub struct Inner {
    pub pool: PgPool,
    pub org_id: Uuid,
    pub ca: CertificateAuthority,
    /// Config blobs live under data_dir/configs (milestone M2).
    #[allow(dead_code)]
    pub data_dir: PathBuf,
}

impl AppState {
    pub fn new(pool: PgPool, org_id: Uuid, ca: CertificateAuthority, data_dir: PathBuf) -> Self {
        Self {
            inner: Arc::new(Inner {
                pool,
                org_id,
                ca,
                data_dir,
            }),
        }
    }
    pub fn pool(&self) -> &PgPool {
        &self.inner.pool
    }
}

/// Returns the id of the organization named `name`, creating it if needed.
pub async fn ensure_organization(pool: &PgPool, name: &str) -> anyhow::Result<Uuid> {
    let id = Uuid::now_v7();
    let row: (Uuid,) = sqlx::query_as(
        "INSERT INTO organization (id, name) VALUES ($1, $2)
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
         RETURNING id",
    )
    .bind(id)
    .bind(name)
    .fetch_one(pool)
    .await?;
    Ok(row.0)
}
