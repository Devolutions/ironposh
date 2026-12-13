//! PSRP session crypto: SecureString encryption and the key-exchange state.
//!
//! MS-PSRP encrypts `SecureString` values with a session key negotiated via
//! `PUBLIC_KEY` / `ENCRYPTED_SESSION_KEY` (AES-256-CBC, zero IV). This module
//! holds that state and the in-place encryption walk; the runspace pool drives
//! the key exchange and calls in here when serializing values.

use aes::Aes256;
use cipher::block_padding::Pkcs7;
use cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use tracing::debug;

#[derive(Debug)]
pub(super) struct KeyExchangeState {
    pub(super) private_key: rsa::RsaPrivateKey,
    pub(super) session_key: Option<Vec<u8>>,
}

/// Decrypts the session key in an `ENCRYPTED_SESSION_KEY` blob's ciphertext.
///
/// The server exports the key with CryptoAPI, which stores the ciphertext little-endian.
pub(super) fn decrypt_session_key(
    private_key: &rsa::RsaPrivateKey,
    ciphertext: &[u8],
) -> rsa::Result<Vec<u8>> {
    let mut ciphertext = ciphertext.to_vec();
    ciphertext.reverse();
    private_key.decrypt(rsa::Pkcs1v15Encrypt, &ciphertext)
}

pub(super) fn encrypt_secure_strings_in_value_rec(
    value: &mut ironposh_psrp::PsValue,
    session_key: Option<&[u8]>,
) -> Result<(), crate::PwshCoreError> {
    use ironposh_psrp::{ComplexObjectContent, Container, PsPrimitiveValue, PsValue};

    match value {
        PsValue::Primitive(PsPrimitiveValue::SecureString(bytes)) => {
            let Some(session_key) = session_key else {
                return Err(crate::PwshCoreError::InvalidResponse(
                    "SecureString encountered but PSRP session key is not established".into(),
                ));
            };
            encrypt_secure_string_bytes_in_place(bytes, session_key)?;
        }
        PsValue::Primitive(_) => {}
        PsValue::Object(obj) => {
            for value in obj.properties.values_mut() {
                encrypt_secure_strings_in_value_rec(value, session_key)?;
            }

            match &mut obj.content {
                ComplexObjectContent::ExtendedPrimitive(p) => {
                    if let PsPrimitiveValue::SecureString(bytes) = p {
                        let Some(session_key) = session_key else {
                            return Err(crate::PwshCoreError::InvalidResponse(
                                "SecureString encountered but PSRP session key is not established"
                                    .into(),
                            ));
                        };
                        encrypt_secure_string_bytes_in_place(bytes, session_key)?;
                    }
                }
                ComplexObjectContent::Container(
                    Container::Stack(items) | Container::Queue(items) | Container::List(items),
                ) => {
                    for item in items.iter_mut() {
                        encrypt_secure_strings_in_value_rec(item, session_key)?;
                    }
                }
                ComplexObjectContent::Container(Container::Dictionary(dict)) => {
                    let entries = std::mem::take(dict);
                    for (mut k, mut v) in entries {
                        encrypt_secure_strings_in_value_rec(&mut k, session_key)?;
                        encrypt_secure_strings_in_value_rec(&mut v, session_key)?;
                        dict.insert(k, v);
                    }
                }
                ComplexObjectContent::Standard | ComplexObjectContent::PsEnums(_) => {}
            }
        }
    }

    Ok(())
}

fn encrypt_secure_string_bytes_in_place(
    bytes: &mut Vec<u8>,
    session_key: &[u8],
) -> Result<(), crate::PwshCoreError> {
    if session_key.len() != 32 {
        return Err(crate::PwshCoreError::InvalidResponse(
            format!(
                "PSRP SecureString encryption requires 32-byte session key; got {}",
                session_key.len()
            )
            .into(),
        ));
    }

    // PowerShell's PSRP SecureString encryption uses AES-256-CBC with a zero IV.
    // The <SS> payload is the ciphertext bytes only (base64 encoded).
    let iv = [0u8; 16];

    let encryptor = cbc::Encryptor::<Aes256>::new_from_slices(session_key, &iv).map_err(|e| {
        crate::PwshCoreError::InvalidResponse(
            format!("Failed to initialize AES encryptor: {e}").into(),
        )
    })?;

    // MS-PSRP SecureString payload is UTF-16LE plaintext encrypted with AES-256-CBC.
    let msg_len = bytes.len();
    let pad = 16 - (msg_len % 16);
    let mut buf = bytes.clone();
    buf.resize(msg_len + pad, 0);
    let ciphertext = encryptor
        .encrypt_padded::<Pkcs7>(&mut buf, msg_len)
        .map_err(|e| {
            crate::PwshCoreError::InvalidResponse(
                format!("Failed to encrypt SecureString (padding): {e}").into(),
            )
        })?;

    let out = ciphertext.to_vec();

    debug!(
        session_key_len = session_key.len(),
        plaintext_len = msg_len,
        encrypted_len = out.len(),
        "encrypted SecureString payload"
    );

    *bytes = out;
    Ok(())
}

/// Returns `true` if `value` contains any `PsPrimitiveValue::SecureString` anywhere in its tree.
pub(super) fn contains_secure_string(value: &ironposh_psrp::PsValue) -> bool {
    use ironposh_psrp::{ComplexObjectContent, Container, PsPrimitiveValue, PsValue};

    match value {
        PsValue::Primitive(PsPrimitiveValue::SecureString(_)) => true,
        PsValue::Primitive(_) => false,
        PsValue::Object(obj) => {
            if obj.properties.values().any(contains_secure_string) {
                return true;
            }
            match &obj.content {
                ComplexObjectContent::ExtendedPrimitive(PsPrimitiveValue::SecureString(_)) => true,
                ComplexObjectContent::Container(
                    Container::Stack(items) | Container::Queue(items) | Container::List(items),
                ) => items.iter().any(contains_secure_string),
                ComplexObjectContent::Container(Container::Dictionary(dict)) => dict
                    .iter()
                    .any(|(k, v)| contains_secure_string(k) || contains_secure_string(v)),
                ComplexObjectContent::ExtendedPrimitive(_)
                | ComplexObjectContent::Standard
                | ComplexObjectContent::PsEnums(_) => false,
            }
        }
    }
}

/// Recursively decrypts inbound `SecureString` payloads in place using the negotiated
/// PSRP AES-256-CBC session key (zero IV, PKCS7 padding). When no session key is
/// established yet, leaves the bytes untouched so non-encrypted traffic never fails.
pub(super) fn decrypt_secure_strings_in_value_rec(
    value: &mut ironposh_psrp::PsValue,
    session_key: Option<&[u8]>,
) -> Result<(), crate::PwshCoreError> {
    use ironposh_psrp::{ComplexObjectContent, Container, PsPrimitiveValue, PsValue};

    let Some(session_key) = session_key else {
        return Ok(());
    };

    match value {
        PsValue::Primitive(PsPrimitiveValue::SecureString(bytes)) => {
            decrypt_secure_string_bytes_in_place(bytes, session_key)?;
        }
        PsValue::Primitive(_) => {}
        PsValue::Object(obj) => {
            for prop_val in obj.properties.values_mut() {
                decrypt_secure_strings_in_value_rec(prop_val, Some(session_key))?;
            }

            match &mut obj.content {
                ComplexObjectContent::ExtendedPrimitive(PsPrimitiveValue::SecureString(bytes)) => {
                    decrypt_secure_string_bytes_in_place(bytes, session_key)?;
                }
                ComplexObjectContent::Container(
                    Container::Stack(items) | Container::Queue(items) | Container::List(items),
                ) => {
                    for item in items.iter_mut() {
                        decrypt_secure_strings_in_value_rec(item, Some(session_key))?;
                    }
                }
                ComplexObjectContent::Container(Container::Dictionary(dict)) => {
                    let entries = std::mem::take(dict);
                    for (mut k, mut v) in entries {
                        decrypt_secure_strings_in_value_rec(&mut k, Some(session_key))?;
                        decrypt_secure_strings_in_value_rec(&mut v, Some(session_key))?;
                        dict.insert(k, v);
                    }
                }
                ComplexObjectContent::ExtendedPrimitive(_)
                | ComplexObjectContent::Standard
                | ComplexObjectContent::PsEnums(_) => {}
            }
        }
    }

    Ok(())
}

fn decrypt_secure_string_bytes_in_place(
    bytes: &mut Vec<u8>,
    session_key: &[u8],
) -> Result<(), crate::PwshCoreError> {
    if bytes.is_empty() {
        return Ok(());
    }
    if session_key.len() != 32 {
        return Err(crate::PwshCoreError::InvalidResponse(
            format!(
                "PSRP SecureString decryption requires 32-byte session key; got {}",
                session_key.len()
            )
            .into(),
        ));
    }
    if !bytes.len().is_multiple_of(16) {
        return Err(crate::PwshCoreError::InvalidResponse(
            format!(
                "PSRP SecureString ciphertext length {} is not a multiple of AES block size",
                bytes.len()
            )
            .into(),
        ));
    }

    let iv = [0u8; 16];
    let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(session_key, &iv).map_err(|e| {
        crate::PwshCoreError::InvalidResponse(
            format!("Failed to initialize AES decryptor: {e}").into(),
        )
    })?;

    let mut buf = bytes.clone();
    let plaintext = decryptor.decrypt_padded::<Pkcs7>(&mut buf).map_err(|e| {
        crate::PwshCoreError::InvalidResponse(
            format!("Failed to decrypt SecureString (unpadding): {e}").into(),
        )
    })?;

    debug!(
        ciphertext_len = bytes.len(),
        plaintext_len = plaintext.len(),
        "decrypted inbound SecureString payload"
    );
    *bytes = plaintext.to_vec();
    Ok(())
}

#[cfg(test)]
mod tests {
    use rsa::pkcs1::DecodeRsaPrivateKey as _;

    use super::{
        contains_secure_string, decrypt_secure_strings_in_value_rec, decrypt_session_key,
        encrypt_secure_strings_in_value_rec,
    };

    #[test]
    fn decrypts_a_session_key_exported_by_cryptoapi() {
        // A SIMPLEBLOB from CryptExportKey, holding an AES-256 key wrapped with the public key of this test key.
        let private_key = rsa::RsaPrivateKey::from_pkcs1_der(include_bytes!(
            "../../test_data/session_key_exchange_rsa_key.der"
        ))
        .unwrap();
        let blob = include_bytes!("../../test_data/session_key_exchange_simple_blob.bin");
        let session_key = include_bytes!("../../test_data/session_key_exchange_session_key.bin");

        let decrypted = decrypt_session_key(&private_key, &blob[12..12 + 256]).unwrap();

        assert_eq!(decrypted, session_key);
    }

    #[test]
    fn secure_string_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 32];
        let secret_utf16: Vec<u8> = "S3cr3t!"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut value = ironposh_psrp::PsValue::Primitive(
            ironposh_psrp::PsPrimitiveValue::SecureString(secret_utf16.clone()),
        );
        assert!(contains_secure_string(&value));
        encrypt_secure_strings_in_value_rec(&mut value, Some(&key)).expect("encrypt");
        decrypt_secure_strings_in_value_rec(&mut value, Some(&key)).expect("decrypt");
        assert_eq!(
            value,
            ironposh_psrp::PsValue::Primitive(ironposh_psrp::PsPrimitiveValue::SecureString(
                secret_utf16
            ))
        );
    }

    #[test]
    fn secure_string_debug_redacts_bytes_and_dictionary_keys_encrypt_roundtrip() {
        use ironposh_psrp::{
            ComplexObject, ComplexObjectContent, Container, PsPrimitiveValue, PsValue,
        };
        use std::collections::BTreeMap;

        let secret_bytes = vec![0x41, 0x00, 0x42, 0x00];
        let sec = PsValue::Primitive(PsPrimitiveValue::SecureString(secret_bytes));
        let debug_str = format!("{sec:?}");
        assert!(
            debug_str.contains("redacted") && !debug_str.contains("65"),
            "Debug output must redact SecureString bytes, got: {debug_str}"
        );

        let mut dict = BTreeMap::new();
        dict.insert(sec.clone(), PsValue::from("val"));
        let mut obj = PsValue::Object(ComplexObject {
            type_def: None,
            to_string: None,
            content: ComplexObjectContent::Container(Container::Dictionary(dict)),
            properties: ironposh_psrp::Properties::new(),
        });
        assert!(contains_secure_string(&obj));

        let key = [0x33u8; 32];
        encrypt_secure_strings_in_value_rec(&mut obj, Some(&key)).expect("encrypt dict key");
        // Verify the key was actually encrypted (no longer equal to plaintext bytes).
        if let PsValue::Object(ref o) = obj
            && let ComplexObjectContent::Container(Container::Dictionary(ref d)) = o.content
        {
            assert!(!d.contains_key(&sec), "dictionary key must be encrypted");
        }
        decrypt_secure_strings_in_value_rec(&mut obj, Some(&key)).expect("decrypt dict key");
        if let PsValue::Object(ref o) = obj
            && let ComplexObjectContent::Container(Container::Dictionary(ref d)) = o.content
        {
            assert!(
                d.contains_key(&sec),
                "dictionary key must decrypt back to original"
            );
        }
    }
}
