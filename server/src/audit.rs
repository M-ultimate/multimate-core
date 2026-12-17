//! Append and verify the hash-chained audit log stored in PostgreSQL.

use multimate_audit::{
    chain, verify_chain, AuditRecord, ChainError, ChainedRecord, Outcome, GENESIS_HASH,
};
use serde::Serialize;
use sqlx::{PgPool, Postgres, Row, Transaction};

/// Fixed key serialising writers to the chain (pg_advisory_xact_lock).
const AUDIT_LOCK_KEY: i64 = 0x4d43_4155_4449_5400; // "MCAUDIT\0"

/// Appends one entry in its own transaction.
pub async fn append(
    pool: &PgPool,
    actor: &str,
    action: &str,
    target: Option<&str>,
    outcome: Outcome,
    details: serde_json::Value,
) -> anyhow::Result<i64> {
    let mut tx = pool.begin().await?;
    let seq = append_tx(&mut tx, actor, action, target, outcome, details).await?;
    tx.commit().await?;
    Ok(seq)
}

/// Appends inside an existing transaction, so the audited change and its audit
/// entry commit or roll back together.
pub async fn append_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    action: &str,
    target: Option<&str>,
    outcome: Outcome,
    details: serde_json::Value,
) -> anyhow::Result<i64> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUDIT_LOCK_KEY)
        .execute(&mut **tx)
        .await?;
    let last = sqlx::query("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        .fetch_optional(&mut **tx)
        .await?;
    let (seq, prev_hash) = match last {
        Some(row) => (
            row.get::<i64, _>("seq") + 1,
            to_hash(row.get::<Vec<u8>, _>("hash"))?,
        ),
        None => (1, GENESIS_HASH),
    };
    let ts =
        time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?;
    let record = AuditRecord {
        seq,
        ts,
        actor: actor.to_owned(),
        action: action.to_owned(),
        target: target.map(str::to_owned),
        outcome,
        details,
    };
    let hash = multimate_audit::link_hash(&prev_hash, &record);
    sqlx::query(
        "INSERT INTO audit_log (seq, ts, actor, action, target, outcome, details, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(record.seq)
    .bind(&record.ts)
    .bind(&record.actor)
    .bind(&record.action)
    .bind(&record.target)
    .bind(record.outcome.as_str())
    .bind(&record.details)
    .bind(&prev_hash[..])
    .bind(&hash[..])
    .execute(&mut **tx)
    .await?;
    Ok(seq)
}

#[derive(Debug, Serialize)]
pub struct Verification {
    pub valid: bool,
    pub checked: i64,
    pub first_invalid_seq: Option<i64>,
    pub head_hash: String,
    pub error: Option<String>,
}

/// Streams the whole chain in pages and verifies it.
pub async fn verify(pool: &PgPool) -> anyhow::Result<Verification> {
    const PAGE: i64 = 5_000;
    let mut anchor = GENESIS_HASH;
    let mut after = 0i64;
    let mut checked = 0i64;
    let mut expected_seq = 1i64;
    loop {
        let rows = sqlx::query(
            "SELECT seq, ts, actor, action, target, outcome, details, prev_hash, hash
             FROM audit_log WHERE seq > $1 ORDER BY seq LIMIT $2",
        )
        .bind(after)
        .bind(PAGE)
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            break;
        }
        let mut page = Vec::with_capacity(rows.len());
        for row in &rows {
            let outcome = match row.get::<String, _>("outcome").as_str() {
                "success" => Outcome::Success,
                "denied" => Outcome::Denied,
                _ => Outcome::Error,
            };
            page.push(ChainedRecord {
                record: AuditRecord {
                    seq: row.get("seq"),
                    ts: row.get("ts"),
                    actor: row.get("actor"),
                    action: row.get("action"),
                    target: row.get("target"),
                    outcome,
                    details: row.get("details"),
                },
                prev_hash: to_hash(row.get("prev_hash"))?,
                hash: to_hash(row.get("hash"))?,
            });
        }
        if page[0].record.seq != expected_seq {
            return Ok(failed(
                checked,
                page[0].record.seq,
                anchor,
                format!("sequence gap before {}", page[0].record.seq),
            ));
        }
        match verify_chain(anchor, &page) {
            Ok(head) => anchor = head,
            Err(e) => {
                let seq = match e {
                    ChainError::BrokenLink { seq }
                    | ChainError::Tampered { seq }
                    | ChainError::Sequence { seq, .. } => seq,
                };
                return Ok(failed(checked, seq, anchor, e.to_string()));
            }
        }
        checked += page.len() as i64;
        after = page.last().map(|r| r.record.seq).unwrap_or(after);
        expected_seq = after + 1;
    }
    Ok(Verification {
        valid: true,
        checked,
        first_invalid_seq: None,
        head_hash: hex::encode(anchor),
        error: None,
    })
}

fn failed(checked: i64, seq: i64, anchor: [u8; 32], error: String) -> Verification {
    Verification {
        valid: false,
        checked,
        first_invalid_seq: Some(seq),
        head_hash: hex::encode(anchor),
        error: Some(error),
    }
}

fn to_hash(v: Vec<u8>) -> anyhow::Result<[u8; 32]> {
    v.try_into()
        .map_err(|_| anyhow::anyhow!("stored hash is not 32 bytes"))
}

#[allow(dead_code)]
fn _assert_chain_api(prev: Option<&ChainedRecord>, r: AuditRecord) -> ChainedRecord {
    chain(prev, r)
}
