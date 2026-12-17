//! Internal certificate authority.
//!
//! v0.1 skeleton: a single ECDSA P-256 CA held by the server signs the server
//! certificate and every agent/collector certificate. Milestone M3 splits it
//! into an offline root and an online intermediate (see the spec).
//!
//! Invariants enforced here:
//! - a component certificate's Common Name is ALWAYS the server-assigned id,
//!   whatever the CSR asked for;
//! - component certificates carry only the clientAuth extended key usage;
//! - lifetimes are short (30 days by default).

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
    PKCS_ECDSA_P256_SHA256,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

pub const DEFAULT_COMPONENT_LIFETIME: Duration = Duration::days(30);
pub const CA_LIFETIME: Duration = Duration::days(3650);
pub const SERVER_LIFETIME: Duration = Duration::days(365);

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("certificate generation failed: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("invalid CSR: {0}")]
    InvalidCsr(String),
    #[error("invalid certificate: {0}")]
    InvalidCertificate(String),
}

/// An issued certificate.
#[derive(Debug, Clone)]
pub struct Issued {
    pub certificate_pem: String,
    pub serial_hex: String,
    pub not_after: OffsetDateTime,
}

/// The CA: its certificate and signing key.
pub struct CertificateAuthority {
    cert_pem: String,
    key: KeyPair,
    params: CertificateParams,
}

impl CertificateAuthority {
    /// Creates a fresh CA for an installation.
    pub fn generate(organization: &str) -> Result<Self, PkiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, organization);
        dn.push(DnType::CommonName, "M-Ultimate Internal CA");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + CA_LIFETIME;
        params.serial_number = Some(random_serial());
        let cert = params.clone().self_signed(&key)?;
        Ok(Self {
            cert_pem: cert.pem(),
            key,
            params,
        })
    }

    /// Reloads a CA from its PEM certificate and PKCS#8 PEM key.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, PkiError> {
        let key = KeyPair::from_pem(key_pem)?;
        let params = CertificateParams::from_ca_cert_pem(cert_pem)?;
        Ok(Self {
            cert_pem: cert_pem.to_owned(),
            key,
            params,
        })
    }

    pub fn certificate_pem(&self) -> &str {
        &self.cert_pem
    }

    /// PKCS#8 PEM of the CA key. Store encrypted (see server `ca.rs`).
    pub fn key_pem(&self) -> String {
        self.key.serialize_pem()
    }

    /// SHA-256 of the DER CA certificate, lowercase hex. Agents pin this.
    pub fn fingerprint_sha256(&self) -> Result<String, PkiError> {
        fingerprint_sha256(&self.cert_pem)
    }

    fn issuer(&self) -> Result<rcgen::Certificate, PkiError> {
        // rcgen 0.13 signs with an issuer Certificate rebuilt from params.
        Ok(self.params.clone().self_signed(&self.key)?)
    }

    /// Issues the server's TLS certificate for the given DNS names / IPs.
    pub fn issue_server(&self, names: &[String]) -> Result<(Issued, String), PkiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(names.to_vec())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "multimate-server");
        params.distinguished_name = dn;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        // Allow IP literals in `names`.
        params.subject_alt_names = names
            .iter()
            .map(|n| match n.parse::<std::net::IpAddr>() {
                Ok(ip) => Ok(SanType::IpAddress(ip)),
                Err(_) => Ok(SanType::DnsName(n.as_str().try_into()?)),
            })
            .collect::<Result<_, rcgen::Error>>()?;
        let issued = self.sign(params, &key, SERVER_LIFETIME)?;
        Ok((issued, key.serialize_pem()))
    }

    /// Signs a component CSR. The CN and SANs requested in the CSR are
    /// discarded and replaced by `component_id`.
    pub fn sign_component_csr(
        &self,
        csr_pem: &str,
        component_id: &str,
        lifetime: Duration,
    ) -> Result<Issued, PkiError> {
        let csr = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|e| PkiError::InvalidCsr(e.to_string()))?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, component_id);
        params.distinguished_name = dn;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + lifetime;
        let serial = random_serial();
        params.serial_number = Some(serial.clone());
        let not_after = params.not_after;
        let issuer = self.issuer()?;
        let cert = params.signed_by(&csr.public_key, &issuer, &self.key)?;
        Ok(Issued {
            certificate_pem: cert.pem(),
            serial_hex: hex::encode(serial.as_ref()),
            not_after,
        })
    }

    fn sign(
        &self,
        mut params: CertificateParams,
        key: &KeyPair,
        lifetime: Duration,
    ) -> Result<Issued, PkiError> {
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + lifetime;
        let serial = random_serial();
        params.serial_number = Some(serial.clone());
        let not_after = params.not_after;
        let issuer = self.issuer()?;
        let cert = params.signed_by(key, &issuer, &self.key)?;
        Ok(Issued {
            certificate_pem: cert.pem(),
            serial_hex: hex::encode(serial.as_ref()),
            not_after,
        })
    }
}

/// Creates a key pair and a CSR on the component side. Returns
/// `(csr_pem, private_key_pem)`. The private key must never leave the machine.
pub fn generate_csr(hostname: &str) -> Result<(String, String), PkiError> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, hostname);
    params.distinguished_name = dn;
    let csr = params.serialize_request(&key)?;
    Ok((csr.pem()?, key.serialize_pem()))
}

/// SHA-256 fingerprint (lowercase hex) of the first certificate in a PEM blob.
pub fn fingerprint_sha256(cert_pem: &str) -> Result<String, PkiError> {
    let der = first_der(cert_pem)?;
    Ok(hex::encode(Sha256::digest(&der)))
}

/// Common Name of a DER certificate, as used for component identity.
pub fn common_name_from_der(der: &[u8]) -> Result<String, PkiError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| PkiError::InvalidCertificate(e.to_string()))?;
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .ok_or_else(|| PkiError::InvalidCertificate("no common name".into()))?;
    cn.as_str()
        .map(str::to_owned)
        .map_err(|e| PkiError::InvalidCertificate(e.to_string()))
}

/// Serial number (lowercase hex, no leading zeros stripped) of a DER certificate.
pub fn serial_hex_from_der(der: &[u8]) -> Result<String, PkiError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| PkiError::InvalidCertificate(e.to_string()))?;
    Ok(hex::encode(cert.raw_serial()))
}

fn first_der(pem: &str) -> Result<Vec<u8>, PkiError> {
    let (_, parsed) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .map_err(|e| PkiError::InvalidCertificate(e.to_string()))?;
    Ok(parsed.contents)
}

fn random_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    // Uses the ring CSPRNG through rcgen's dependency tree would be indirect;
    // a fresh key's public bytes are random, but we prefer the OS RNG directly.
    getrandom(&mut bytes);
    bytes[0] &= 0x7f; // positive INTEGER
    bytes[0] |= 0x01; // no leading zero byte, keeps DER and hex forms identical
    SerialNumber::from_slice(&bytes)
}

fn getrandom(buf: &mut [u8]) {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .expect("OS random source unavailable");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_cn_is_forced_to_server_id() {
        let ca = CertificateAuthority::generate("Test").unwrap();
        let (csr, _key) = generate_csr("evil-requested-name").unwrap();
        let issued = ca
            .sign_component_csr(&csr, "agent-123", DEFAULT_COMPONENT_LIFETIME)
            .unwrap();
        let der = first_der(&issued.certificate_pem).unwrap();
        assert_eq!(common_name_from_der(&der).unwrap(), "agent-123");
        assert_eq!(serial_hex_from_der(&der).unwrap(), issued.serial_hex);
    }

    #[test]
    fn ca_round_trips_through_pem() {
        let ca = CertificateAuthority::generate("Test").unwrap();
        let fp = ca.fingerprint_sha256().unwrap();
        let again = CertificateAuthority::from_pem(ca.certificate_pem(), &ca.key_pem()).unwrap();
        assert_eq!(again.fingerprint_sha256().unwrap(), fp);
        let (csr, _) = generate_csr("h").unwrap();
        assert!(again
            .sign_component_csr(&csr, "a", Duration::days(1))
            .is_ok());
    }

    #[test]
    fn rejects_garbage_csr() {
        let ca = CertificateAuthority::generate("Test").unwrap();
        assert!(matches!(
            ca.sign_component_csr("not a csr", "a", Duration::days(1)),
            Err(PkiError::InvalidCsr(_))
        ));
    }
}
