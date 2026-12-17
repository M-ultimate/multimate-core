//! CA and server certificate persistence.
//!
//! v0.1 skeleton: the CA key is a 0600 file in the data directory.
//! Milestone M3 encrypts it with a key-encryption key and moves the root offline.

use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::Context;
use multimate_pki::CertificateAuthority;
use tonic::transport::{Certificate, Identity};

pub const CA_CERT: &str = "ca.crt";
const CA_KEY: &str = "ca.key";
const SERVER_CERT: &str = "server.crt";
const SERVER_KEY: &str = "server.key";

/// TLS material the gRPC listeners need.
#[derive(Clone)]
pub struct ServerTls {
    pub identity: Identity,
    pub client_ca: Certificate,
}

pub fn load_or_create(dir: &Path, org: &str) -> anyhow::Result<CertificateAuthority> {
    let cert_path = dir.join(CA_CERT);
    let key_path = dir.join(CA_KEY);
    if cert_path.exists() && key_path.exists() {
        check_private(&key_path)?;
        let ca = CertificateAuthority::from_pem(
            &fs::read_to_string(&cert_path)?,
            &fs::read_to_string(&key_path)?,
        )
        .context("loading CA")?;
        tracing::info!(fingerprint = %ca.fingerprint_sha256()?, "loaded internal CA");
        return Ok(ca);
    }
    let ca = CertificateAuthority::generate(org)?;
    write_private(&key_path, &ca.key_pem())?;
    fs::write(&cert_path, ca.certificate_pem())?;
    tracing::warn!(fingerprint = %ca.fingerprint_sha256()?, "generated a NEW internal CA; back up {}", key_path.display());
    Ok(ca)
}

/// Loads the server certificate, re-issuing it when absent or when the
/// requested names changed.
pub fn server_identity(
    dir: &Path,
    ca: &CertificateAuthority,
    names: &[String],
) -> anyhow::Result<ServerTls> {
    let cert_path = dir.join(SERVER_CERT);
    let key_path = dir.join(SERVER_KEY);
    let names_path = dir.join("server.names");
    let wanted = names.join(",");
    let current = fs::read_to_string(&names_path).unwrap_or_default();
    if !(cert_path.exists() && key_path.exists() && current == wanted) {
        let (issued, key_pem) = ca.issue_server(names)?;
        write_private(&key_path, &key_pem)?;
        fs::write(&cert_path, &issued.certificate_pem)?;
        fs::write(&names_path, &wanted)?;
        tracing::info!(names = %wanted, "issued server certificate");
    }
    Ok(ServerTls {
        identity: Identity::from_pem(fs::read(&cert_path)?, fs::read(&key_path)?),
        client_ca: Certificate::from_pem(ca.certificate_pem()),
    })
}

fn write_private(path: &Path, content: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(content.as_bytes())?;
    Ok(())
}

fn check_private(path: &Path) -> anyhow::Result<()> {
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    anyhow::ensure!(
        mode & 0o077 == 0,
        "{} must not be readable by group or others (mode {:o})",
        path.display(),
        mode
    );
    Ok(())
}
