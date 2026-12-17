//! Hash-chained audit records.
//!
//! Every entry stores `hash = SHA-256(prev_hash || canonical(entry))`. Changing,
//! inserting or deleting any entry breaks every hash after it, which
//! [`verify_chain`] detects. Exporting the head hash outside the server
//! (see the spec) also detects a full rewrite of the chain.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hash of the (virtual) entry before the first one.
pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Result of an audited operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Success,
    Denied,
    Error,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Denied => "denied",
            Outcome::Error => "error",
        }
    }
}

/// The hashed content of an audit entry. `seq` and `ts` are part of it, so an
/// entry cannot be moved in time or reordered without detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: i64,
    /// RFC 3339 UTC timestamp with microseconds, as stored.
    pub ts: String,
    /// `user:<id>`, `agent:<id>`, `collector:<id>` or `system`.
    pub actor: String,
    /// Dotted verb, e.g. `enrollment.token.create`.
    pub action: String,
    pub target: Option<String>,
    pub outcome: Outcome,
    /// Must not contain secrets. Keys are sorted during canonicalisation.
    pub details: serde_json::Value,
}

/// A record with its chain links, as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct ChainedRecord {
    pub record: AuditRecord,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ChainError {
    #[error("entry {seq}: prev_hash does not match the previous entry")]
    BrokenLink { seq: i64 },
    #[error("entry {seq}: hash does not match its content")]
    Tampered { seq: i64 },
    #[error("entry {seq}: sequence gap or reordering (expected {expected})")]
    Sequence { seq: i64, expected: i64 },
}

/// Canonical byte form: JSON with object keys sorted recursively, no
/// insignificant whitespace. `serde_json::Value` maps are BTreeMaps unless the
/// `preserve_order` feature is on, which this crate does not enable.
pub fn canonical_bytes(record: &AuditRecord) -> Vec<u8> {
    let value = serde_json::to_value(record).expect("AuditRecord always serialises");
    serde_json::to_vec(&sort_keys(value)).expect("Value always serialises")
}

fn sort_keys(v: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(map) => {
            let sorted: std::collections::BTreeMap<String, Value> =
                map.into_iter().map(|(k, v)| (k, sort_keys(v))).collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sort_keys).collect()),
        other => other,
    }
}

/// Computes the hash that links `record` after `prev_hash`.
pub fn link_hash(prev_hash: &[u8; 32], record: &AuditRecord) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev_hash);
    h.update(canonical_bytes(record));
    h.finalize().into()
}

/// Appends a record after `prev` (or the genesis hash).
pub fn chain(prev: Option<&ChainedRecord>, record: AuditRecord) -> ChainedRecord {
    let prev_hash = prev.map(|p| p.hash).unwrap_or(GENESIS_HASH);
    let hash = link_hash(&prev_hash, &record);
    ChainedRecord {
        record,
        prev_hash,
        hash,
    }
}

/// Verifies a contiguous run of records. `anchor` is the hash of the record
/// just before the first one (the genesis hash for a full chain).
/// Returns the head hash on success.
pub fn verify_chain<'a, I>(anchor: [u8; 32], records: I) -> Result<[u8; 32], ChainError>
where
    I: IntoIterator<Item = &'a ChainedRecord>,
{
    let mut expected_prev = anchor;
    let mut expected_seq: Option<i64> = None;
    for r in records {
        let seq = r.record.seq;
        if let Some(exp) = expected_seq {
            if seq != exp {
                return Err(ChainError::Sequence { seq, expected: exp });
            }
        }
        if r.prev_hash != expected_prev {
            return Err(ChainError::BrokenLink { seq });
        }
        if link_hash(&r.prev_hash, &r.record) != r.hash {
            return Err(ChainError::Tampered { seq });
        }
        expected_prev = r.hash;
        expected_seq = Some(seq + 1);
    }
    Ok(expected_prev)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rec(seq: i64, action: &str) -> AuditRecord {
        AuditRecord {
            seq,
            ts: format!("2026-12-16T21:00:{:02}.000000Z", seq),
            actor: "user:alice".into(),
            action: action.into(),
            target: Some("asset:1".into()),
            outcome: Outcome::Success,
            details: json!({"b": 1, "a": {"z": true, "y": [2, 1]}}),
        }
    }

    fn build(n: i64) -> Vec<ChainedRecord> {
        let mut out: Vec<ChainedRecord> = Vec::new();
        for i in 1..=n {
            let next = chain(out.last(), rec(i, "asset.update"));
            out.push(next);
        }
        out
    }

    #[test]
    fn valid_chain_verifies() {
        let c = build(5);
        assert_eq!(verify_chain(GENESIS_HASH, &c).unwrap(), c[4].hash);
    }

    #[test]
    fn canonical_form_ignores_key_order() {
        let mut a = rec(1, "x");
        let mut b = rec(1, "x");
        a.details = json!({"a": 1, "b": 2});
        b.details = json!({"b": 2, "a": 1});
        assert_eq!(canonical_bytes(&a), canonical_bytes(&b));
    }

    #[test]
    fn modified_content_is_detected() {
        let mut c = build(5);
        c[2].record.action = "asset.delete".into();
        assert_eq!(
            verify_chain(GENESIS_HASH, &c),
            Err(ChainError::Tampered { seq: 3 })
        );
    }

    #[test]
    fn rehashed_entry_breaks_next_link() {
        let mut c = build(5);
        c[2].record.action = "asset.delete".into();
        c[2].hash = link_hash(&c[2].prev_hash, &c[2].record);
        assert_eq!(
            verify_chain(GENESIS_HASH, &c),
            Err(ChainError::BrokenLink { seq: 4 })
        );
    }

    #[test]
    fn deleted_entry_is_detected() {
        let mut c = build(5);
        c.remove(2);
        assert_eq!(
            verify_chain(GENESIS_HASH, &c),
            Err(ChainError::Sequence {
                seq: 4,
                expected: 3
            })
        );
    }

    #[test]
    fn verifies_from_an_anchor() {
        let c = build(6);
        assert!(verify_chain(c[2].hash, &c[3..]).is_ok());
    }
}
