//! A VM's own certificate authority, which signs the certificates its
//! intercepted connections are answered with, and the guest command that
//! makes the guest trust it with nothing installed.

use std::{collections::HashMap, sync::Arc};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Where the CA lands in the guest: the `update-ca-certificates` drop-in
/// directory, so a later package update keeps it.
pub const GUEST_CA_PATH: &str = "/usr/local/share/ca-certificates/blast-vm-ca.crt";

/// The system trust bundle the CA is added to. Most TLS clients read it, and
/// the ones that read a variable are pointed at it ([`super::TRUST_ENV`]).
pub const GUEST_TRUST_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

#[derive(Clone, Serialize, Deserialize)]
pub struct CaPem {
    pub cert: String,
    pub key: String,
}

impl std::fmt::Debug for CaPem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaPem").finish_non_exhaustive()
    }
}

pub fn generate() -> Result<CaPem> {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "BLAST VM CA");
    params.distinguished_name = name;
    let key = KeyPair::generate().context("generate the CA key")?;
    let cert = params.self_signed(&key).context("sign the CA")?;
    Ok(CaPem {
        cert: cert.pem(),
        key: key.serialize_pem(),
    })
}

/// Shell that writes the CA where the guest trusts it, once: added to the
/// system bundle, or the bundle itself in a guest that has none.
pub fn guest_trust_command(ca: &CaPem) -> String {
    let signature = ca.cert.lines().nth(1).unwrap_or_default();
    format!(
        "set -e; C={GUEST_CA_PATH}; B={GUEST_TRUST_BUNDLE}; mkdir -p \"$(dirname \"$C\")\" \"$(dirname \"$B\")\"; \
         printf '%s' '{cert}' > \"$C\"; \
         if [ -f \"$B\" ]; then grep -qF '{signature}' \"$B\" || cat \"$C\" >> \"$B\"; else cat \"$C\" > \"$B\"; fi",
        cert = ca.cert,
    )
}

/// Names whose certificates a [`Signer`] keeps.
const MAX_LEAVES: usize = 256;

/// Answers each name a guest connects to with a certificate the VM's CA
/// signs, made once per name.
pub struct Signer {
    issuer: rcgen::Certificate,
    key: rcgen::KeyPair,
    leaves: std::sync::Mutex<HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer").finish_non_exhaustive()
    }
}

impl Signer {
    pub fn new(ca: &CaPem) -> Result<Self> {
        let key = rcgen::KeyPair::from_pem(&ca.key).context("read the CA key")?;
        let issuer = rcgen::CertificateParams::from_ca_cert_pem(&ca.cert)
            .context("read the CA")?
            .self_signed(&key)
            .context("load the CA")?;
        Ok(Self {
            issuer,
            key,
            leaves: std::sync::Mutex::default(),
        })
    }

    pub fn leaf(&self, name: &str) -> Result<Arc<rustls::sign::CertifiedKey>> {
        if let Some(leaf) = self.leaves.lock().expect("leaves lock").get(name) {
            return Ok(leaf.clone());
        }
        let key = rcgen::KeyPair::generate().context("generate a leaf key")?;
        let mut params =
            rcgen::CertificateParams::new(vec![name.to_owned()]).context("name the leaf")?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let cert = params
            .signed_by(&key, &self.issuer, &self.key)
            .context("sign the leaf")?;
        let der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let signing = rustls::crypto::ring::sign::any_supported_type(&der)
            .map_err(|error| anyhow::anyhow!("leaf key: {error}"))?;
        let leaf = Arc::new(rustls::sign::CertifiedKey::new(
            vec![cert.der().clone()],
            signing,
        ));
        {
            let mut leaves = self.leaves.lock().expect("leaves lock");
            // The guest picks the names, so the cache starts over rather than
            // grow without bound.
            if leaves.len() >= MAX_LEAVES {
                leaves.clear();
            }
            leaves.insert(name.to_owned(), leaf.clone());
        }
        Ok(leaf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;

    #[test]
    fn a_leaf_verifies_against_the_ca_it_was_made_from() {
        let ca = generate().unwrap();
        let signer = Signer::new(&ca).unwrap();
        let leaf = signer.leaf("api.example.com").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        let ca_der: rustls::pki_types::CertificateDer<'static> =
            rustls::pki_types::pem::PemObject::from_pem_slice(ca.cert.as_bytes()).unwrap();
        roots.add(ca_der).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();
        let name = rustls::pki_types::ServerName::try_from("api.example.com").unwrap();
        verifier
            .verify_server_cert(
                &leaf.cert[0],
                &[],
                &name,
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .unwrap();
        assert!(guest_trust_command(&ca).contains(GUEST_CA_PATH));
    }
}
