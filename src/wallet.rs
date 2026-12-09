//! Key files: one Ed25519 secret key per wallet, hex in `<home>/wallets/<name>.key`.

use ed25519_dalek::SigningKey;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Data dir for the CLI: `$TESSARET_HOME`, or `~/.tessaret`.
pub fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("TESSARET_HOME") {
        return h.into();
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".tessaret")
}

/// Wallet and node names become file and folder names: letters, digits, `-` and `_` only.
pub(crate) fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        return Err(format!("bad name {name:?} (letters, digits, - and _ only)"));
    }
    Ok(())
}

fn key_path(home: &Path, name: &str) -> Result<PathBuf, String> {
    // Stops path traversal: a name like "../x" must not write a key outside the wallets folder.
    check_name(name)?;
    Ok(home.join("wallets").join(format!("{name}.key")))
}

/// Makes a new random key and saves it; never overwrites an existing wallet.
pub fn create(home: &Path, name: &str) -> Result<SigningKey, String> {
    let path = key_path(home, name)?;
    let shown = path.display();
    std::fs::create_dir_all(home.join("wallets")).map_err(|e| format!("{shown}: {e}"))?;
    let key = SigningKey::generate(&mut rand::rng());
    let mut file = OpenOptions::new()
        .write(true)
        // Stops losing coins: create_new refuses to replace an existing key file.
        .create_new(true)
        // Stops other local users reading the secret key.
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("{shown}: {e}"))?;
    file.write_all(hex::encode(key.to_bytes()).as_bytes())
        .map_err(|e| format!("{shown}: {e}"))?;
    Ok(key)
}

pub fn load(home: &Path, name: &str) -> Result<SigningKey, String> {
    let path = key_path(home, name)?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes: [u8; 32] = hex::decode(text.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{}: not a 32-byte hex key", path.display()))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Base58 of the public key, the same form `chain::Tx` uses.
pub fn address(key: &SigningKey) -> String {
    bs58::encode(key.verifying_key().as_bytes()).into_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn create_then_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let key = create(dir.path(), "alice").unwrap();
        let loaded = load(dir.path(), "alice").unwrap();
        assert_eq!(address(&key), address(&loaded));
        let mode = std::fs::metadata(dir.path().join("wallets/alice.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn create_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let key = create(dir.path(), "alice").unwrap();
        assert!(create(dir.path(), "alice").is_err());
        assert_eq!(address(&load(dir.path(), "alice").unwrap()), address(&key));
    }

    #[test]
    fn bad_name_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["", "../x", "a/b"] {
            assert!(create(dir.path(), name).is_err(), "{name:?} accepted");
        }
    }
}
