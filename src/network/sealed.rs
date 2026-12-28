//! Local and portable network records use distinct authenticated domains.
//! Forks inherit the decoded document and seal it again under the child's id.
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

use anyhow::{ensure, Context};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN},
    rand::{SecureRandom, SystemRandom},
};

use super::VmNetwork;

const MAGIC: &[u8] = b"BLAST-NETWORK\x01";

pub(super) struct Cipher {
    key: LessSafeKey,
    pool: String,
    migrate: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Location {
    Local,
    Snapshot,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid encrypted network record",
    )
}

impl Cipher {
    pub(super) fn load(
        path: &Path,
        data: &Path,
        storage: Option<&Path>,
        pool: &str,
        migrate: bool,
    ) -> anyhow::Result<Self> {
        ensure!(path.is_absolute(), "network_key_file must be absolute");
        let path = path.canonicalize().context("locate network_key_file")?;
        for root in [Some(data), storage].into_iter().flatten() {
            ensure!(
                !path.starts_with(root.canonicalize()?),
                "network_key_file must be outside data and snapshot directories"
            );
        }
        let file = File::open(path).context("open network_key_file")?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file(),
            "network_key_file must be a regular file"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                matches!(metadata.mode() & 0o777, 0o400 | 0o600) && metadata.nlink() == 1,
                "network_key_file must have mode 0400 or 0600 and no hard links"
            );
        }
        let mut text = Vec::new();
        file.take(66).read_to_end(&mut text)?;
        let mut bytes = [0; 32];
        let parsed = hex::decode_to_slice(text.strip_suffix(b"\n").unwrap_or(&text), &mut bytes);
        text.fill(0);
        ensure!(
            parsed.is_ok(),
            "network_key_file must contain 64 hex digits"
        );
        let key = UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| invalid())?;
        bytes.fill(0);
        Ok(Self {
            key: LessSafeKey::new(key),
            pool: pool.to_owned(),
            migrate,
        })
    }

    fn aad(&self, vm: &str, location: Location) -> Aad<Vec<u8>> {
        let mut bytes = MAGIC.to_vec();
        bytes.push(match location {
            Location::Local => 1,
            Location::Snapshot => 2,
        });
        bytes.extend_from_slice(&(self.pool.len() as u64).to_be_bytes());
        bytes.extend_from_slice(self.pool.as_bytes());
        bytes.extend_from_slice(vm.as_bytes());
        Aad::from(bytes)
    }

    pub(super) fn seal(
        &self,
        mut body: Vec<u8>,
        vm: &str,
        location: Location,
    ) -> io::Result<Vec<u8>> {
        let mut nonce = [0; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("generate network nonce"))?;
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                self.aad(vm, location),
                &mut body,
            )
            .map_err(|_| io::Error::other("seal network record"))?;
        let mut record = MAGIC.to_vec();
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&body);
        Ok(record)
    }

    pub(super) fn read(
        &self,
        path: &Path,
        mut bytes: Vec<u8>,
        vm: &str,
        location: Location,
    ) -> io::Result<VmNetwork> {
        if self.migrate && bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{') {
            let network = VmNetwork::read(&bytes, vm).map_err(|_| invalid())?;
            let sealed = self.seal(bytes, vm, location)?;
            crate::durable::write_private_atomic(path, &sealed)?;
            return Ok(network);
        }
        if !bytes.starts_with(MAGIC) {
            return Err(invalid());
        }
        let record = &mut bytes[MAGIC.len()..];
        let (nonce, ciphertext) = record.split_at_mut_checked(NONCE_LEN).ok_or_else(invalid)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| invalid())?;
        let plaintext = self
            .key
            .open_in_place(nonce, self.aad(vm, location), ciphertext)
            .map_err(|_| invalid())?;
        VmNetwork::read(plaintext, vm).map_err(|_| invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WorkerConfig;
    use crate::network::{ca::CaPem, Networks, PORTABLE_FILE};
    use std::fs;

    fn worker(root: &Path) -> WorkerConfig {
        let key = root.join("network.key");
        crate::durable::write_private_atomic(&key, "ab".repeat(32).as_bytes()).unwrap();
        WorkerConfig {
            control_plane_endpoint: Some("https://control.example".into()),
            pool_id: Some("pool-1".into()),
            api_key: Some("fixture".into()),
            network_key_file: Some(key),
            ..WorkerConfig::default()
        }
    }

    fn document() -> VmNetwork {
        let mut doc = VmNetwork::default();
        doc.network
            .secrets
            .insert("TOKEN".into(), "secret-value".into());
        doc.ca = Some(CaPem {
            cert: "cert".into(),
            key: "private-material".into(),
        });
        doc
    }

    #[tokio::test]
    async fn network_and_ca_round_trip_only_for_the_intended_pool_vm_and_location() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let snap = tempfile::tempdir().unwrap();
        let mut cfg = worker(root.path());
        let networks = Networks::configured(data.path(), &cfg).unwrap();
        networks.adopt("source", document()).await.unwrap();
        networks
            .write_portable(snap.path(), "source")
            .await
            .unwrap();
        let path = snap.path().join(PORTABLE_FILE);
        let portable = fs::read(&path).unwrap();
        let local = fs::read(data.path().join("network/source.json")).unwrap();
        for bytes in [&portable, &local] {
            assert!(bytes.starts_with(MAGIC));
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("secret-value"));
            assert!(!text.contains("private-material"));
        }
        let replacement = Networks::configured(other.path(), &cfg).unwrap();
        replacement
            .restore_portable(snap.path(), "source")
            .await
            .unwrap();
        let restored = replacement.get("source").await.unwrap();
        assert_eq!(restored.ca.as_ref().unwrap().key, "private-material");
        replacement
            .adopt("child", restored.inherited())
            .await
            .unwrap();
        let restarted = Networks::configured(other.path(), &cfg).unwrap();
        assert_eq!(
            restarted.rules("child").await.secrets["TOKEN"],
            "secret-value"
        );
        assert!(replacement
            .restore_portable(snap.path(), "child")
            .await
            .is_err());
        cfg.pool_id = Some("pool-2".into());
        assert!(Networks::configured(other.path(), &cfg).is_err());
        cfg.pool_id = Some("pool-1".into());
        fs::write(cfg.network_key_file.as_ref().unwrap(), "cd".repeat(32)).unwrap();
        assert!(Networks::configured(data.path(), &cfg).is_err());
        let mut damaged = portable.clone();
        *damaged.last_mut().unwrap() ^= 1;
        for bad in [
            local.as_slice(),
            damaged.as_slice(),
            &portable[..=MAGIC.len()],
        ] {
            fs::write(&path, bad).unwrap();
            assert!(replacement
                .restore_portable(snap.path(), "source")
                .await
                .is_err());
        }
        fs::remove_file(path).unwrap();
        assert!(replacement
            .restore_portable(snap.path(), "source")
            .await
            .is_err());
        assert_eq!(
            replacement.rules("source").await.secrets["TOKEN"],
            "secret-value"
        );
    }

    #[tokio::test]
    async fn plaintext_requires_explicit_migration_and_reopens_in_strict_mode() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let snap = tempfile::tempdir().unwrap();
        let mut cfg = worker(root.path());
        let legacy = Networks::durable(data.path()).unwrap();
        legacy.adopt("vm", document()).await.unwrap();
        legacy.write_portable(snap.path(), "vm").await.unwrap();
        assert!(Networks::configured(data.path(), &cfg).is_err());
        cfg.migrate_plaintext_network = true;
        let migrated = Networks::configured(data.path(), &cfg).unwrap();
        migrated.restore_portable(snap.path(), "vm").await.unwrap();
        cfg.migrate_plaintext_network = false;
        let strict = Networks::configured(data.path(), &cfg).unwrap();
        strict.restore_portable(snap.path(), "vm").await.unwrap();
        assert_eq!(strict.rules("vm").await.secrets["TOKEN"], "secret-value");
    }

    #[test]
    fn remote_workers_require_a_private_key_outside_worker_storage() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let mut cfg = worker(root.path());
        assert!(Networks::configured(root.path(), &cfg).is_err());
        cfg.storage_dir = Some(root.path().to_path_buf());
        assert!(Networks::configured(data.path(), &cfg).is_err());
        cfg.storage_dir = None;
        fs::write(cfg.network_key_file.as_ref().unwrap(), "short").unwrap();
        assert!(Networks::configured(data.path(), &cfg).is_err());
        cfg.network_key_file = None;
        assert!(Networks::configured(data.path(), &cfg).is_err());
    }
}
