//! Users, sessions and permission checks.
//!
//! v0.1 skeleton: password + bearer session. TOTP is part of milestone M3
//! (the column exists; login refuses write roles without it once enabled).

use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::ApiError;
use crate::state::AppState;

pub const SESSION_LIFETIME: Duration = Duration::hours(8);

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("hashing password: {e}"))
}

pub fn verify_password(password: &str, phc: &str) -> bool {
    PasswordHash::new(phc)
        .map(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
        .unwrap_or(false)
}

/// A dummy hash so unknown usernames cost the same time as known ones.
fn dummy_hash() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| hash_password("timing-equaliser").expect("argon2 works"))
}

pub async fn bootstrap_owner(
    pool: &PgPool,
    org_id: Uuid,
    username: &str,
    password: &str,
) -> anyhow::Result<Uuid> {
    anyhow::ensure!(
        password.len() >= 12,
        "owner password must have at least 12 characters"
    );
    let mut tx = pool.begin().await?;
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM app_user")
        .fetch_one(&mut *tx)
        .await?;
    anyhow::ensure!(
        count == 0,
        "users already exist; bootstrap is only for the first account"
    );
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO app_user (id, org_id, username, password_hash) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(org_id)
    .bind(username)
    .bind(hash_password(password)?)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO user_role (user_id, role) VALUES ($1, 'owner')")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(id)
}

/// Checks credentials. Returns the user id on success.
pub async fn check_credentials(
    pool: &PgPool,
    username: &str,
    password: &str,
) -> anyhow::Result<Option<Uuid>> {
    let row: Option<(Uuid, String, bool)> =
        sqlx::query_as("SELECT id, password_hash, disabled FROM app_user WHERE username = $1")
            .bind(username)
            .fetch_optional(pool)
            .await?;
    match row {
        Some((id, phc, false)) if verify_password(password, &phc) => Ok(Some(id)),
        Some(_) => Ok(None),
        None => {
            let _ = verify_password(password, dummy_hash());
            Ok(None)
        }
    }
}

/// Creates a session and returns the raw bearer token (shown once).
pub async fn create_session(
    pool: &PgPool,
    user_id: Uuid,
) -> anyhow::Result<(String, OffsetDateTime)> {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = format!(
        "mus_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    );
    let expires = OffsetDateTime::now_utc() + SESSION_LIFETIME;
    sqlx::query("INSERT INTO api_session (token_hash, user_id, expires_at) VALUES ($1, $2, $3)")
        .bind(Sha256::digest(token.as_bytes()).to_vec())
        .bind(user_id)
        .bind(expires)
        .execute(pool)
        .await?;
    Ok((token, expires))
}

pub async fn revoke_session(pool: &PgPool, token: &str) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE api_session SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL",
    )
    .bind(Sha256::digest(token.as_bytes()).to_vec())
    .execute(pool)
    .await?;
    Ok(())
}

/// The authenticated caller of a REST request.
#[derive(Debug, Clone)]
pub struct Caller {
    pub user_id: Uuid,
    pub token: String,
    pub permissions: Vec<String>,
}

impl Caller {
    pub fn actor(&self) -> String {
        format!("user:{}", self.user_id)
    }
    pub fn has(&self, permission: &str) -> bool {
        self.permissions.iter().any(|p| p == "*" || p == permission)
    }
    pub fn require(&self, permission: &str) -> Result<(), ApiError> {
        if self.has(permission) {
            Ok(())
        } else {
            Err(ApiError::forbidden(permission))
        }
    }
}

impl FromRequestParts<AppState> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_owned)
            .ok_or_else(ApiError::expired)?;
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT s.user_id FROM api_session s JOIN app_user u ON u.id = s.user_id
             WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now() AND NOT u.disabled",
        )
        .bind(Sha256::digest(token.as_bytes()).to_vec())
        .fetch_optional(state.pool())
        .await?;
        let (user_id,) = row.ok_or_else(ApiError::expired)?;
        // v0.1: organization-wide roles only; site scoping is enforced in M3.
        let permissions: Vec<(String,)> = sqlx::query_as(
            "SELECT DISTINCT rp.permission FROM user_role ur
             JOIN role_permission rp ON rp.role = ur.role WHERE ur.user_id = $1",
        )
        .bind(user_id)
        .fetch_all(state.pool())
        .await?;
        Ok(Caller {
            user_id,
            token,
            permissions: permissions.into_iter().map(|p| p.0).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_round_trip() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("x", "not-a-phc-string"));
    }

    #[test]
    fn wildcard_permission() {
        let c = Caller {
            user_id: Uuid::nil(),
            token: String::new(),
            permissions: vec!["*".into()],
        };
        assert!(c.has("anything.at.all"));
        let v = Caller {
            user_id: Uuid::nil(),
            token: String::new(),
            permissions: vec!["asset.read".into()],
        };
        assert!(v.has("asset.read"));
        assert!(!v.has("asset.write"));
    }
}
