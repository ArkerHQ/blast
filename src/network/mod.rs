//! VM network rules: what each VM's are, where they are kept, and the
//! services that apply them outside the guest.
//!
//! Every `SmolVM` machine starts with mediated egress bound to this worker's
//! [`decider`], so each outbound TCP flow is decided here before it is
//! dialed, and a write applies to a running VM at once. A VM without rules
//! has its flows dialed directly; nothing it sends passes through BLAST. A
//! rule about requests has its connections terminated by [`intercept`]
//! with the VM's own CA, which the guest is made to trust ([`ca`]).

pub mod ca;
pub mod decider;
pub mod intercept;
pub mod policy;
pub mod schedule;
mod sealed;
pub mod spec;

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use sealed::{Cipher, Location};
pub use spec::Network;

/// What this worker keeps of one VM's network.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VmNetwork {
    pub network: Network,
    /// The VM's CA, made the first time its rules read requests.
    #[serde(default)]
    pub ca: Option<ca::CaPem>,
    /// The guest trusts `ca`.
    #[serde(default)]
    pub ca_trusted: bool,
    /// Each schedule rule's last firing, by the time it was due then.
    #[serde(default)]
    pub fired: HashMap<String, std::time::SystemTime>,
}

impl VmNetwork {
    /// A fork's: its source's rules and CA, which its guest already trusts.
    pub fn inherited(&self) -> Self {
        let mut network = self.network.clone();
        network.revision = 1;
        Self {
            network,
            fired: HashMap::new(),
            ..self.clone()
        }
    }

    /// One kept by this worker or by 0.1.5. 0.1.5 kept its rules in a format
    /// this worker does not read, so such a VM is refused every outbound
    /// connection, and only its owner reaches its ports, until its network
    /// is written again; its schedule is kept.
    fn read(bytes: &[u8], vm_id: &str) -> serde_json::Result<Self> {
        let mut kept: serde_json::Value = serde_json::from_slice(bytes)?;
        if let Some(network) = kept.get_mut("network") {
            let old = ["egress", "inbound", "document"]
                .iter()
                .any(|field| network.get(field).is_some());
            if old {
                tracing::warn!(
                    vm_id,
                    "the VM's network is in 0.1.5's format: it is refused every outbound \
                     connection until its network is written again"
                );
                *network = serde_json::json!({
                    "rules": {"refuse-all": {"type": "outbound", "priority": 1, "action": "deny"}},
                    "schedule": network.get("schedule").cloned().unwrap_or_default(),
                    "revision": network.get("revision").cloned().unwrap_or_else(|| 0.into()),
                });
            }
        }
        serde_json::from_value(kept)
    }
}

/// Every VM's network, kept one file per VM under the data directory: the
/// rules hold secrets, so the files are private.
#[derive(Clone, Default)]
pub struct Networks {
    inner: Arc<RwLock<HashMap<String, VmNetwork>>>,
    dir: Option<Arc<PathBuf>>,
    cipher: Option<Arc<Cipher>>,
    /// Signers made from each VM's CA, made once.
    signers: Arc<std::sync::Mutex<HashMap<String, Arc<ca::Signer>>>>,
}

impl Networks {
    #[cfg(test)]
    pub fn durable(data_dir: &Path) -> anyhow::Result<Self> {
        Self::load(data_dir, None)
    }

    pub fn configured(
        data_dir: &Path,
        worker: &crate::config::WorkerConfig,
    ) -> anyhow::Result<Self> {
        let remote = worker.remote()?;
        let cipher = match worker.network_key_file.as_deref() {
            Some(path) => Some(Arc::new(Cipher::load(
                path,
                data_dir,
                worker.storage_dir.as_deref(),
                remote
                    .as_ref()
                    .map_or("standalone", |config| config.pool_id.as_str()),
                worker.migrate_plaintext_network,
            )?)),
            None if remote.is_some() || worker.migrate_plaintext_network => {
                anyhow::bail!(
                    "[worker] network_key_file is required for pool workers and migration"
                )
            }
            None => None,
        };
        Self::load(data_dir, cipher)
    }

    /// Check any local snapshot before allowing pending generations to be uploaded.
    /// A snapshot may legitimately predate the live network revision.
    pub fn check_snapshot(&self, snap_dir: &Path, vm_id: &str) -> std::io::Result<()> {
        if let Some(cipher) = &self.cipher {
            let path = snap_dir.join(PORTABLE_FILE);
            if path.try_exists()? {
                cipher.read(&path, std::fs::read(&path)?, vm_id, Location::Snapshot)?;
            }
        }
        Ok(())
    }

    pub const fn encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    fn load(data_dir: &Path, cipher: Option<Arc<Cipher>>) -> anyhow::Result<Self> {
        let dir = data_dir.join("network");
        std::fs::create_dir_all(&dir)?;
        let mut networks = HashMap::new();
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            let Some(vm_id) = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".json"))
            else {
                continue;
            };
            let bytes = std::fs::read(&path)?;
            let network = match &cipher {
                Some(cipher) => cipher.read(&path, bytes, vm_id, Location::Local)?,
                None => VmNetwork::read(&bytes, vm_id)?,
            };
            networks.insert(vm_id.to_owned(), network);
        }
        Ok(Self {
            inner: Arc::new(RwLock::new(networks)),
            dir: Some(Arc::new(dir)),
            cipher,
            signers: Arc::default(),
        })
    }

    pub async fn get(&self, vm_id: &str) -> Option<VmNetwork> {
        self.inner.read().await.get(vm_id).cloned()
    }

    /// The VM's rules, or none when it has none.
    pub async fn rules(&self, vm_id: &str) -> Network {
        self.get(vm_id)
            .await
            .map(|network| network.network)
            .unwrap_or_default()
    }

    /// Writes `network` for `vm_id`, giving it the next revision; refused
    /// when `expected` names a revision that is not the current one.
    pub async fn put(
        &self,
        vm_id: &str,
        mut network: VmNetwork,
        expected: Option<u64>,
    ) -> Result<VmNetwork, Conflict> {
        let mut map = self.inner.write().await;
        let current = map.get(vm_id).map_or(0, |held| held.network.revision);
        if expected.is_some_and(|expected| expected != current) {
            return Err(Conflict::Revision(current));
        }
        network.network.revision = current + 1;
        self.persist(vm_id, Some(&network))
            .map_err(Conflict::Storage)?;
        map.insert(vm_id.to_owned(), network.clone());
        drop(map);
        Ok(network)
    }

    /// Keeps `network` for a VM as it came, revision included: a fork's, or
    /// one restored with its snapshot.
    pub async fn adopt(&self, vm_id: &str, network: VmNetwork) -> std::io::Result<()> {
        let mut map = self.inner.write().await;
        self.persist(vm_id, Some(&network))?;
        map.insert(vm_id.to_owned(), network);
        drop(map);
        Ok(())
    }

    pub async fn forget(&self, vm_id: &str) -> std::io::Result<()> {
        let mut map = self.inner.write().await;
        self.persist(vm_id, None)?;
        map.remove(vm_id);
        drop(map);
        self.signers.lock().expect("signers lock").remove(vm_id);
        Ok(())
    }

    /// The signer of `vm_id`'s CA, if it has one.
    pub async fn signer(&self, vm_id: &str) -> Option<Arc<ca::Signer>> {
        if let Some(signer) = self.signers.lock().expect("signers lock").get(vm_id) {
            return Some(signer.clone());
        }
        let pem = self.get(vm_id).await?.ca?;
        let signer = Arc::new(
            ca::Signer::new(&pem)
                .inspect_err(|error| tracing::warn!(vm_id, err = %format!("{error:#}"), "the VM's CA is unusable"))
                .ok()?,
        );
        self.signers
            .lock()
            .expect("signers lock")
            .insert(vm_id.to_owned(), signer.clone());
        Some(signer)
    }

    /// Every VM with rules to apply on a timer.
    pub async fn scheduled(&self) -> Vec<(String, Vec<spec::ScheduleRule>)> {
        self.inner
            .read()
            .await
            .iter()
            .filter(|(_, network)| !network.network.schedule.is_empty())
            .map(|(vm_id, network)| (vm_id.clone(), network.network.schedule.clone()))
            .collect()
    }

    pub async fn fired(&self, vm_id: &str, rule: &str) -> Option<std::time::SystemTime> {
        self.inner.read().await.get(vm_id)?.fired.get(rule).copied()
    }

    pub async fn mark_fired(&self, vm_id: &str, rule: &str, due: std::time::SystemTime) {
        let mut map = self.inner.write().await;
        let Some(network) = map.get_mut(vm_id) else {
            return;
        };
        network.fired.insert(rule.to_owned(), due);
        let network = network.clone();
        let persisted = self.persist(vm_id, Some(&network));
        drop(map);
        if let Err(error) = persisted {
            tracing::warn!(vm_id, err = %error, "persisting a schedule rule's firing failed");
        }
    }

    fn serialize(
        &self,
        vm_id: &str,
        network: &VmNetwork,
        location: Location,
    ) -> std::io::Result<Vec<u8>> {
        let bytes = serde_json::to_vec(network).map_err(std::io::Error::other)?;
        match &self.cipher {
            Some(cipher) => cipher.seal(bytes, vm_id, location),
            None => Ok(bytes),
        }
    }

    fn persist(&self, vm_id: &str, network: Option<&VmNetwork>) -> std::io::Result<()> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        let path = dir.join(format!("{vm_id}.json"));
        match network {
            Some(network) => crate::durable::write_private_atomic(
                &path,
                &self.serialize(vm_id, network, Location::Local)?,
            ),
            None => match std::fs::remove_file(&path) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            },
        }
    }
}

/// The VM's network beside its snapshot, so the worker that resumes it
/// from storage applies the same rules.
pub const PORTABLE_FILE: &str = ".blast-network.json";

impl Networks {
    pub async fn write_portable(&self, snap_dir: &Path, vm_id: &str) -> std::io::Result<()> {
        let path = snap_dir.join(PORTABLE_FILE);
        match self.get(vm_id).await {
            None if self.encrypted() => {
                Err(std::io::Error::other("missing VM network at checkpoint"))
            }
            Some(network) => crate::durable::write_private_atomic(
                &path,
                &self.serialize(vm_id, &network, Location::Snapshot)?,
            ),
            None => match std::fs::remove_file(&path) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            },
        }
    }

    pub async fn restore_portable(&self, snap_dir: &Path, vm_id: &str) -> std::io::Result<()> {
        let path = snap_dir.join(PORTABLE_FILE);
        match std::fs::read(&path) {
            Ok(bytes) => {
                let network = match &self.cipher {
                    Some(cipher) => cipher.read(&path, bytes, vm_id, Location::Snapshot)?,
                    None => VmNetwork::read(&bytes, vm_id).map_err(std::io::Error::other)?,
                };
                self.adopt(vm_id, network).await
            }
            Err(error) if !self.encrypted() && error.kind() == std::io::ErrorKind::NotFound => {
                self.forget(vm_id).await
            }
            Err(error) => Err(error),
        }
    }
}

#[derive(Debug)]
pub enum Conflict {
    /// The current revision, which the write did not name.
    Revision(u64),
    Storage(std::io::Error),
}

/// Environment every run of a VM whose guest trusts its CA gets, unless the
/// run sets it: the tools that read their trust from a variable read the
/// system bundle the CA was added to.
pub const TRUST_ENV: [(&str, &str); 4] = [
    ("NODE_EXTRA_CA_CERTS", ca::GUEST_TRUST_BUNDLE),
    ("SSL_CERT_FILE", ca::GUEST_TRUST_BUNDLE),
    ("CURL_CA_BUNDLE", ca::GUEST_TRUST_BUNDLE),
    ("REQUESTS_CA_BUNDLE", ca::GUEST_TRUST_BUNDLE),
];

impl Networks {
    /// [`TRUST_ENV`] for `vm_id`, when its guest trusts its CA: what a run's
    /// or a terminal's environment starts from.
    pub async fn trust_env(&self, vm_id: &str) -> HashMap<String, String> {
        if !self
            .get(vm_id)
            .await
            .is_some_and(|network| network.ca_trusted)
        {
            return HashMap::new();
        }
        TRUST_ENV
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A VM's network as 0.1.5 kept it, written by 0.1.5's own code.
    const V015_RECORD: &str = r#"{"network":{"egress":{"default":"deny","rules":[{"action":"allow","hosts":[{"name":"example.com","subdomains":false}]}]},"inbound":{"rules":[{"action":"allow","ports":[8080]}],"restricted":true},"schedule":[],"document":null,"revision":1},"ca":null,"ca_trusted":false,"fired":{}}"#;

    #[tokio::test]
    async fn a_network_kept_by_0_1_5_refuses_everything_until_written_again() {
        let data = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(data.path().join("network")).unwrap();
        std::fs::write(data.path().join("network/vm-old.json"), V015_RECORD).unwrap();
        let snap = tempfile::tempdir().unwrap();
        std::fs::write(snap.path().join(PORTABLE_FILE), V015_RECORD).unwrap();

        let networks = Networks::durable(data.path()).unwrap();
        let held = networks.rules("vm-old").await;
        assert!(!held.allows_every_connection());
        assert!(held
            .rules
            .values()
            .all(|rule| rule.outbound() && !rule.allows()));
        assert_eq!(held.revision, 1);

        networks
            .restore_portable(snap.path(), "vm-restored")
            .await
            .unwrap();
        assert_eq!(networks.rules("vm-restored").await, held);

        networks
            .put("vm-old", VmNetwork::default(), Some(1))
            .await
            .unwrap();
        let reread = Networks::durable(data.path()).unwrap();
        assert!(reread.rules("vm-old").await.allows_every_connection());
    }
}
