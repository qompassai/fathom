//! fathom-crypto — protected bundle-store decryption for Unity IL2CPP titles.
//!
//! General capability landed from the SiNiSistar 2 full-RE lane (2026-12-20):
//! some Unity titles ship their AssetBundle store as extensionless hash-named
//! files, each a Rijndael-256-CBC-PKCS7 encrypted UnityFS bundle (KeySize =
//! BlockSize = 256 — Rijndael, not AES). The 32-byte key and IV are assembled
//! at runtime: a serialized MonoBehaviour's string fields (found on a named
//! GameObject in resources.assets) are concatenated with const suffixes held
//! in a cipher utility class. Recovery route of record:
//!   1. census the IL2CPP crypto surface for the cipher class + const fields;
//!   2. read the ISIL of the key-assembly method to learn the concatenation;
//!   3. extract the serialized component's fields from resources.assets;
//!   4. assemble key/IV, decrypt, verify the `UnityFS\0` magic on every file.
//! Gate of record: 3,146 / 3,146 bundles decrypted and UnityFS-verified
//! (SiNiSistar 2, Unity 2022.3.62f2), cross-checked by two independent
//! implementations (Python + C) byte-identically before this Rust port,
//! whose known-vector test asserts the reference ciphertext byte-for-byte.

pub mod rijndael;

pub use rijndael::{cbc_decrypt, cbc_encrypt, DecryptError};

/// Assemble a 32-byte key/IV from a runtime field part and a const suffix,
/// the concatenation pattern recovered from the key-assembly method's ISIL.
/// Returns None unless the assembled length is exactly 32 bytes.
pub fn assemble_key_material(field_part: &str, const_suffix: &str) -> Option<[u8; 32]> {
    let joined = format!("{field_part}{const_suffix}");
    let bytes = joined.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Some(out)
}

/// Decrypt one encrypted bundle and verify the UnityFS magic.
/// Fail-closed: any cipher error or magic mismatch is an error, never a
/// partial plaintext.
pub fn decrypt_unity_bundle(
    key: &[u8; 32],
    iv: &[u8; 32],
    ciphertext: &[u8],
) -> Result<Vec<u8>, DecryptError> {
    let pt = cbc_decrypt(key, iv, ciphertext)?;
    if !pt.starts_with(b"UnityFS\0") {
        return Err(DecryptError::BadPadding);
    }
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn known_vector_matches_reference_ciphertext() {
        // testvector.json of record: produced by the independent reference
        // implementation cross-checked against AES-256 on the 128-bit path
        // and byte-identical to the C decryptor on real holding data.
        let v: serde_json::Value = serde_json::from_str(include_str!("../testvector.json")).unwrap();
        let key: [u8; 32] = hex(v["key"].as_str().unwrap()).try_into().unwrap();
        let iv: [u8; 32] = hex(v["iv"].as_str().unwrap()).try_into().unwrap();
        let pt = hex(v["pt_hex"].as_str().unwrap());
        let expect = hex(v["ct_hex"].as_str().unwrap());
        assert_eq!(cbc_encrypt(&key, &iv, &pt), expect);
        assert_eq!(cbc_decrypt(&key, &iv, &expect).unwrap(), pt);
    }

    #[test]
    fn key_assembly_requires_exactly_32_bytes() {
        assert!(assemble_key_material("D9AB89AA56F56730", "01127802CDEF00BC").is_some());
        assert!(assemble_key_material("short", "01127802CDEF00BC").is_none());
    }

    #[test]
    fn bundle_magic_is_enforced() {
        let key = [7u8; 32];
        let iv = [3u8; 32];
        let not_a_bundle = cbc_encrypt(&key, &iv, b"definitely not a bundle payload......");
        assert!(decrypt_unity_bundle(&key, &iv, &not_a_bundle).is_err());
        let mut good = b"UnityFS\0".to_vec();
        good.extend_from_slice(&[0u8; 24]);
        let ct = cbc_encrypt(&key, &iv, &good);
        assert_eq!(decrypt_unity_bundle(&key, &iv, &ct).unwrap(), good);
    }

    #[test]
    fn wrong_key_is_refused() {
        let key = [1u8; 32];
        let iv = [2u8; 32];
        let mut pt = b"UnityFS\0".to_vec();
        pt.extend_from_slice(&[9u8; 24]);
        let ct = cbc_encrypt(&key, &iv, &pt);
        assert!(decrypt_unity_bundle(&[8u8; 32], &iv, &ct).is_err());
    }
}
