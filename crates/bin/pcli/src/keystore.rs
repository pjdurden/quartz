//! Password protection for the wallet's spend key.
//!
//! The key is encrypted with ChaCha20-Poly1305 under a key derived from the
//! password with Argon2id. The stored text is `v1:` followed by the hex of
//! `salt (16 bytes) || nonce (12 bytes) || ciphertext`.

use std::path::Path;

use anyhow::Context as _;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, NewAead},
    ChaCha20Poly1305, Key, Nonce,
};
use quartz_keys::SpendKey;
use rand_core::{OsRng, RngCore as _};

const PREFIX: &str = "v1:";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
/// Argon2id cost: 64 MiB of memory, 3 passes. About a tenth of a second on a
/// laptop, which is what makes guessing passwords expensive.
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;

fn derive_key(password: &str, salt: &[u8]) -> anyhow::Result<[u8; 32]> {
    let params = Params::new(MEMORY_KIB, PASSES, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("key derivation parameters: {e}"))?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow::anyhow!("key derivation failed: {e}"))?;
    Ok(key)
}

/// Encrypts a spend key under a password.
pub fn encrypt(spend_key: &SpendKey, password: &str) -> anyhow::Result<String> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = derive_key(password, &salt)?;
    let ciphertext = ChaCha20Poly1305::new(Key::from_slice(&key))
        .encrypt(Nonce::from_slice(&nonce), spend_key.to_string().as_bytes())
        .map_err(|_| anyhow::anyhow!("could not encrypt the spend key"))?;
    let mut bytes = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
    bytes.extend_from_slice(&salt);
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&ciphertext);
    Ok(format!("{PREFIX}{}", hex::encode(bytes)))
}

/// Decrypts a spend key. A wrong password is an error, never a wrong key.
pub fn decrypt(encrypted: &str, password: &str) -> anyhow::Result<SpendKey> {
    let bytes = encrypted
        .strip_prefix(PREFIX)
        .and_then(|text| hex::decode(text).ok())
        .filter(|bytes| bytes.len() > SALT_LEN + NONCE_LEN)
        .context("the encrypted spend key in the configuration is damaged")?;
    let (salt, rest) = bytes.split_at(SALT_LEN);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    let key = derive_key(password, salt)?;
    let plaintext = ChaCha20Poly1305::new(Key::from_slice(&key))
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| anyhow::anyhow!("wrong password"))?;
    String::from_utf8(plaintext)
        .ok()
        .and_then(|text| text.parse().ok())
        .context("the encrypted spend key in the configuration is damaged")
}

fn read_password_file(path: &Path) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("could not read the password file {}", path.display()))?;
    Ok(text.trim_end_matches(['\r', '\n']).to_string())
}

/// Gets the password of an existing wallet: from the file if one was given,
/// otherwise by asking on the terminal.
pub fn ask_password(password_file: Option<&Path>) -> anyhow::Result<String> {
    match password_file {
        Some(path) => read_password_file(path),
        None => rpassword::prompt_password("Wallet password: ").context(
            "could not ask for the wallet password; when there is no terminal, \
             use --password-file",
        ),
    }
}

/// Gets a password for a new wallet, asking twice on the terminal.
pub fn ask_new_password(password_file: Option<&Path>) -> anyhow::Result<String> {
    let password = match password_file {
        Some(path) => read_password_file(path)?,
        None => {
            let hint = "could not ask for a password; when there is no terminal, use \
                        --password-file, or --unencrypted to store the key without one";
            let first = rpassword::prompt_password("Choose a wallet password: ").context(hint)?;
            let second = rpassword::prompt_password("Repeat the password: ").context(hint)?;
            anyhow::ensure!(first == second, "the two passwords are different");
            first
        }
    };
    anyhow::ensure!(!password.is_empty(), "the password is empty");
    if password.chars().count() < 10 {
        eprintln!(
            "warning: this password is short. Anyone who copies the wallet file can try \
             passwords offline; a short one will not hold for long."
        );
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_wrong_password() {
        let spend_key = SpendKey::new([9; 32], 0);
        let encrypted = encrypt(&spend_key, "correct horse").expect("encrypt");
        assert!(!encrypted.contains(&spend_key.to_string()));
        assert_eq!(
            decrypt(&encrypted, "correct horse").expect("decrypt"),
            spend_key
        );
        let error = decrypt(&encrypted, "wrong horse").expect_err("wrong password");
        assert_eq!(error.to_string(), "wrong password");
        // Each encryption uses a fresh salt and nonce.
        assert_ne!(
            encrypted,
            encrypt(&spend_key, "correct horse").expect("encrypt")
        );
        // Damage is detected.
        let mut damaged = encrypted.clone();
        damaged.pop();
        damaged.push(if encrypted.ends_with('0') { '1' } else { '0' });
        assert!(decrypt(&damaged, "correct horse").is_err());
        assert!(decrypt("v1:00", "correct horse").is_err());
    }
}
