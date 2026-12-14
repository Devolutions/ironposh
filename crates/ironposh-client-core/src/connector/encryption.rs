use std::fmt::Debug;

use tracing::{debug, info, instrument, warn};

use crate::{
    PwshCoreError,
    connector::{
        auth_sequence::SspiAuthContext,
        authenticator::SspiAuthenticator,
        http::{ENCRYPTION_BOUNDARY, HttpBody},
    },
};

#[expect(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Eq)]
pub enum EncryptionOptions {
    IncludeHeader {
        header: String,
    },
    Sspi {
        encryption_provider: EncryptionProvider,
    },
}

#[derive(Debug)]
pub struct EncryptionProvider {
    id: uuid::Uuid,
    /// The SSPI context owns the message sequence numbers for both directions
    /// (sspi >= 0.23), so there is no counter here.
    context: SspiAuthContext,
    require_encryption: bool,
}

impl PartialEq for EncryptionProvider {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for EncryptionProvider {}

#[derive(Debug)]
pub enum EncryptionResult {
    Encrypted { token: Vec<u8> },
    EncryptionNotPerformed,
}

#[derive(Debug)]
pub enum DecryptionResult {
    Decrypted(Vec<u8>),
    DecryptionNotPerformed,
}

impl EncryptionProvider {
    pub fn new(context: SspiAuthContext, require_encryption: bool) -> Self {
        Self {
            id: uuid::Uuid::new_v4(),
            context,
            require_encryption,
        }
    }

    /// High-level method to encrypt a string into an `HttpBody`.
    ///
    /// Per MS-WSMV §§2.2.9.1.1–2.2.9.1.2, Negotiate/Kerberos/NTLM HTTP sealing
    /// emits a single `multipart/encrypted` message regardless of payload size
    /// (`multipart/x-multi-encrypted` 16 KiB chunking is specific to CredSSP).
    #[instrument(skip(self, data))]
    pub fn encrypt(&mut self, data: &str) -> Result<HttpBody, PwshCoreError> {
        let plain_len = data.len();

        debug!(
            xml_to_encrypt = data,
            data_len = plain_len,
            "Encrypting XML body"
        );

        if !self.require_encryption {
            debug!("Encryption not required, returning original XML body");
            return Ok(HttpBody::Xml(data.to_owned()));
        }

        let mut sealed_bytes = data.as_bytes().to_vec();
        let token = match self.wrap(&mut sealed_bytes)? {
            EncryptionResult::Encrypted { token } => token,
            EncryptionResult::EncryptionNotPerformed => {
                return Ok(HttpBody::Xml(data.to_owned()));
            }
        };

        let mut body: Vec<u8> = Vec::with_capacity(
            128 + 64 + token.len() + sealed_bytes.len() + ENCRYPTION_BOUNDARY.len() * 4,
        );
        append_encrypted_part(
            &mut body,
            ENCRYPTION_BOUNDARY,
            plain_len,
            &token,
            &sealed_bytes,
        );

        // Closing boundary (no extra CRLF before it)
        write_str(&mut body, "--");
        write_str(&mut body, ENCRYPTION_BOUNDARY);
        write_str(&mut body, "--");
        write_crlf(&mut body);

        Ok(HttpBody::Encrypted(body))
    }

    /// High-level method to decrypt an `HttpBody` into a UTF-8 XML string.
    ///
    /// Supports both single-part `multipart/encrypted` and multi-part
    /// `multipart/x-multi-encrypted` responses, honoring the `boundary=`
    /// parameter from `headers` (falling back to `ENCRYPTION_BOUNDARY`).
    #[instrument(skip(self, data, headers))]
    pub fn decrypt(
        &mut self,
        data: HttpBody,
        headers: &[(String, String)],
    ) -> Result<String, PwshCoreError> {
        info!(
            body_type = ?data,
            "Decrypting HTTP body"
        );
        let encrypted_data = match data {
            HttpBody::Encrypted(bytes) | HttpBody::MultiEncrypted(bytes) => bytes,
            other => {
                debug!("Body is not encrypted, returning as-is");
                return Ok(other.as_str()?.to_owned());
            }
        };
        debug!(
            encrypted_data_len = encrypted_data.len(),
            "Processing encrypted HTTP body"
        );

        // Reject CredSSP TLS-record framing explicitly rather than feeding it to SPNEGO unwrap.
        if find_subsequence_ascii_case_insensitive(
            &encrypted_data,
            b"application/HTTP-CredSSP-session-encrypted",
        )
        .is_some()
        {
            return Err(PwshCoreError::Auth(
                "CredSSP encrypted payloads (application/HTTP-CredSSP-session-encrypted) are not supported",
            ));
        }

        let boundary = HttpBody::extract_multipart_boundary(headers)
            .unwrap_or_else(|| ENCRYPTION_BOUNDARY.to_owned());

        let binary_payloads = extract_binary_payloads(&encrypted_data, &boundary)?;
        debug!(
            part_count = binary_payloads.len(),
            %boundary,
            "Extracted encrypted binary payload parts"
        );

        let mut all_decrypted = Vec::new();

        for (part_idx, binary_payload) in binary_payloads.iter().enumerate() {
            if binary_payload.len() < 4 {
                return Err(PwshCoreError::InternalError(format!(
                    "Binary payload part {part_idx} too short to contain length prefix"
                )));
            }

            let token_len = u32::from_le_bytes([
                binary_payload[0],
                binary_payload[1],
                binary_payload[2],
                binary_payload[3],
            ]) as usize;

            debug!(part_idx, token_len, "Read token length from binary payload");

            if binary_payload.len() < 4 + token_len {
                return Err(PwshCoreError::InternalError(format!(
                    "Binary payload part {part_idx} too short: expected at least {} bytes, got {}",
                    4 + token_len,
                    binary_payload.len()
                )));
            }

            let token = &binary_payload[4..4 + token_len];
            let mut ciphertext = binary_payload[4 + token_len..].to_vec();

            match self.unwrap(token, &mut ciphertext)? {
                DecryptionResult::Decrypted(items) => {
                    all_decrypted.extend_from_slice(&items);
                }
                DecryptionResult::DecryptionNotPerformed => {
                    return Err(PwshCoreError::InvalidState("Decryption was not performed"));
                }
            }
        }

        let decrypted = String::from_utf8(all_decrypted).map_err(|e| {
            PwshCoreError::InternalError(format!("Failed to decode decrypted body: {e}"))
        })?;

        if decrypted.contains("<s:Fault")
            || decrypted.contains("HTTP 5")
            || decrypted.contains("Error")
        {
            warn!(
                xml_decrypted = %decrypted,
                decrypted_len = decrypted.len(),
                "decrypted XML body contains error content"
            );
        } else {
            debug!(
                xml_decrypted = decrypted.as_str(),
                decrypted_len = decrypted.len(),
                "Successfully decrypted XML body"
            );
        }

        Ok(decrypted)
    }

    /// Extract the binary payload from a multipart/encrypted HTTP body
    fn wrap(&mut self, data: &mut [u8]) -> Result<EncryptionResult, PwshCoreError> {
        if !self.require_encryption {
            debug!("Encryption not required, skipping wrap");
            return Ok(EncryptionResult::EncryptionNotPerformed);
        }

        let token = match &mut self.context {
            SspiAuthContext::Ntlm(auth_context) => {
                SspiAuthenticator::wrap(&mut auth_context.provider, data)
            }
            SspiAuthContext::Kerberos(auth_context) => {
                SspiAuthenticator::wrap(&mut auth_context.provider, data)
            }
            SspiAuthContext::Negotiate(auth_context) => {
                SspiAuthenticator::wrap(&mut auth_context.provider, data)
            }
        }?;

        Ok(EncryptionResult::Encrypted { token })
    }

    fn unwrap(&mut self, token: &[u8], data: &mut [u8]) -> Result<DecryptionResult, PwshCoreError> {
        if !self.require_encryption {
            debug!("Decryption not required, skipping unwrap");
            return Ok(DecryptionResult::DecryptionNotPerformed);
        }

        let decrypted = match &mut self.context {
            SspiAuthContext::Ntlm(auth_context) => {
                SspiAuthenticator::unwrap(&mut auth_context.provider, token, data)
            }
            SspiAuthContext::Kerberos(auth_context) => {
                SspiAuthenticator::unwrap(&mut auth_context.provider, token, data)
            }
            SspiAuthContext::Negotiate(auth_context) => {
                SspiAuthenticator::unwrap(&mut auth_context.provider, token, data)
            }
        }?;

        Ok(DecryptionResult::Decrypted(decrypted))
    }
}

fn append_encrypted_part(
    body: &mut Vec<u8>,
    boundary: &str,
    plain_len: usize,
    token: &[u8],
    sealed_bytes: &[u8],
) {
    let token_len_le = (token.len() as u32).to_le_bytes();

    // Part A — metadata only
    write_str(body, "--");
    write_str(body, boundary);
    write_crlf(body);
    write_str(
        body,
        "Content-Type: application/HTTP-SPNEGO-session-encrypted",
    );
    write_crlf(body);
    write_str(
        body,
        "OriginalContent: type=application/soap+xml;charset=UTF-8;Length=",
    );
    write_str(body, &plain_len.to_string());
    write_crlf(body);

    // Part B — binary payload (4-byte token length + security trailer + ciphertext)
    write_str(body, "--");
    write_str(body, boundary);
    write_crlf(body);
    write_str(body, "Content-Type: application/octet-stream");
    write_crlf(body);

    body.extend_from_slice(&token_len_le);
    body.extend_from_slice(token);
    body.extend_from_slice(sealed_bytes);
}

/// Extract all `application/octet-stream` binary payloads from a single-part
/// (`multipart/encrypted`) or multi-part (`multipart/x-multi-encrypted`) body.
#[instrument(skip(data), fields(data_len = data.len(), %boundary))]
fn extract_binary_payloads(data: &[u8], boundary: &str) -> Result<Vec<Vec<u8>>, PwshCoreError> {
    let delimiter = format!("--{boundary}");
    let delim_bytes = delimiter.as_bytes();
    let header_patterns: &[&[u8]] = &[
        b"Content-Type: application/octet-stream",
        b"Content-Type:application/octet-stream",
    ];

    let mut payloads = Vec::new();
    let mut cursor = 0usize;

    while cursor < data.len() {
        // Find the next occurrence of an octet-stream header (case-insensitive).
        let Some((rel_pos, pat_len)) = header_patterns
            .iter()
            .filter_map(|pat| {
                find_subsequence_ascii_case_insensitive(&data[cursor..], pat)
                    .map(|pos| (pos, pat.len()))
            })
            .min_by_key(|(pos, _)| *pos)
        else {
            break;
        };

        let header_pos = cursor + rel_pos;
        let mut binary_start = header_pos + pat_len;
        if data[binary_start..].starts_with(b"\r\n") {
            binary_start += 2;
        } else if data[binary_start..].starts_with(b"\n") {
            binary_start += 1;
        }

        // End of this binary part is the next `--{boundary}` (which also matches `--{boundary}--`).
        let binary_end = find_subsequence(&data[binary_start..], delim_bytes)
            .map_or(data.len(), |pos| binary_start + pos);

        if binary_end > binary_start {
            payloads.push(data[binary_start..binary_end].to_vec());
        }

        cursor = binary_end;
        // Stop if we reached the closing `--{boundary}--`.
        if data[cursor..].starts_with(delim_bytes)
            && data[cursor + delim_bytes.len()..].starts_with(b"--")
        {
            break;
        }
        if cursor < data.len() {
            cursor += delim_bytes.len();
        }
    }

    if payloads.is_empty() {
        return Err(PwshCoreError::InternalError(
            "Could not find binary payload in multipart body".to_string(),
        ));
    }

    Ok(payloads)
}

#[cfg(test)]
fn extract_binary_payload(data: &[u8]) -> Result<Vec<u8>, PwshCoreError> {
    let mut payloads = extract_binary_payloads(data, ENCRYPTION_BOUNDARY)?;
    Ok(payloads.remove(0))
}

#[inline]
fn write_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(s.as_bytes());
}

#[inline]
fn write_crlf(buf: &mut Vec<u8>) {
    buf.extend_from_slice(b"\r\n");
}

/// Find the position of a subsequence within a byte slice
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }

    if haystack.len() < needle.len() {
        return None;
    }

    (0..=(haystack.len() - needle.len())).find(|&i| haystack[i..i + needle.len()] == *needle)
}

fn find_subsequence_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    (0..=(haystack.len() - needle.len()))
        .find(|&i| haystack[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_ENCRYPTED_SOAP: &str = include_str!("../../test_data/real_encrypted_soap.txt");

    fn hex_decode(hex_str: &str) -> Vec<u8> {
        (0..hex_str.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .expect("Invalid hex string")
    }

    #[test]
    fn test_extract_binary_payload_from_real_data() {
        // Decode the hex string to bytes
        let encrypted_data = hex_decode(REAL_ENCRYPTED_SOAP.trim());

        println!(
            "Total encrypted data length: {} bytes",
            encrypted_data.len()
        );

        // Try to extract the binary payload using our standalone function
        let result = extract_binary_payload(&encrypted_data);

        match result {
            Ok(binary_payload) => {
                println!(
                    "Successfully extracted binary payload: {} bytes",
                    binary_payload.len()
                );

                // Verify we have at least 4 bytes for the length prefix
                assert!(binary_payload.len() >= 4, "Binary payload too short");

                // Read the token length
                let token_len = u32::from_le_bytes([
                    binary_payload[0],
                    binary_payload[1],
                    binary_payload[2],
                    binary_payload[3],
                ]) as usize;

                println!("Token length: {token_len} bytes");

                // Verify the structure makes sense
                assert!(token_len > 0, "Token length should be greater than 0");
                assert!(
                    binary_payload.len() >= 4 + token_len,
                    "Payload should contain token + encrypted data"
                );

                let encrypted_data_len = binary_payload.len() - 4 - token_len;
                println!("Encrypted data length: {encrypted_data_len} bytes");

                // Print first few bytes of each section for debugging
                println!(
                    "First 16 bytes of binary payload: {:02x?}",
                    &binary_payload[..16.min(binary_payload.len())]
                );
                if binary_payload.len() > 4 + token_len {
                    let encrypted_start = 4 + token_len;
                    let encrypted_end = (encrypted_start + 16).min(binary_payload.len());
                    println!(
                        "First 16 bytes of encrypted data: {:02x?}",
                        &binary_payload[encrypted_start..encrypted_end]
                    );
                }
            }
            Err(e) => {
                panic!("Failed to extract binary payload: {e}");
            }
        }
    }

    #[test]
    fn test_multipart_structure_parsing() {
        let encrypted_data = hex_decode(REAL_ENCRYPTED_SOAP.trim());

        // Convert to string to examine the multipart structure
        let data_str = String::from_utf8_lossy(&encrypted_data);
        println!("Multipart structure:");
        println!("{data_str}");

        // Look for our expected boundary
        let boundary = format!("--{ENCRYPTION_BOUNDARY}");
        println!("Looking for boundary: '{boundary}'");

        let parts: Vec<&str> = data_str.split(&boundary).collect();
        println!("Found {} parts", parts.len());

        for (i, part) in parts.iter().enumerate() {
            println!(
                "Part {}: '{}'",
                i,
                part.chars().take(100).collect::<String>()
            );
        }

        // Look for the octet-stream header
        let octet_stream_header = "Content-Type: application/octet-stream";
        if data_str.contains(octet_stream_header) {
            println!("Found octet-stream header");
        } else {
            println!("octet-stream header NOT found");
        }
    }

    #[test]
    fn extracts_all_parts_from_multi_encrypted_body_with_custom_boundary() {
        let boundary = "Custom-WinRM-Boundary";
        let mut body = Vec::new();
        append_encrypted_part(&mut body, boundary, 5, b"tok1", b"part1");
        append_encrypted_part(&mut body, boundary, 6, b"tok22", b"part22");
        append_encrypted_part(&mut body, boundary, 7, b"tok333", b"part333");
        write_str(&mut body, "--");
        write_str(&mut body, boundary);
        write_str(&mut body, "--");
        write_crlf(&mut body);

        let headers = vec![(
            "Content-Type".to_owned(),
            format!(
                r#"multipart/x-multi-encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="{boundary}""#
            ),
        )];
        assert!(HttpBody::is_encrypted_content_type(&headers[0].1));
        assert_eq!(
            HttpBody::extract_multipart_boundary(&headers).as_deref(),
            Some(boundary)
        );

        let parts = extract_binary_payloads(&body, boundary).expect("extract all parts");
        assert_eq!(parts.len(), 3);
        assert_eq!(&parts[0][4..8], b"tok1");
        assert_eq!(&parts[0][8..], b"part1");
        assert_eq!(&parts[1][4..9], b"tok22");
        assert_eq!(&parts[1][9..], b"part22");
        assert_eq!(&parts[2][4..10], b"tok333");
        assert_eq!(&parts[2][10..], b"part333");
    }
}
