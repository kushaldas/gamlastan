// gamlastan crypto decryptor - SAML decryption wrapping bergshamra::enc.

use bergshamra_enc::{
    context::DEFAULT_MAX_PBKDF2_ITERATIONS, decrypt::decrypt, decrypt::decrypt_to_bytes, EncContext,
};
use bergshamra_keys::KeysManager;

use crate::crypto::error::CryptoError;

const RSA_1_5: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";

/// SAML decryption for EncryptedAssertion, EncryptedID, and EncryptedAttribute.
pub struct SamlDecryptor {
    /// Reusable XML-Enc context holding the decryption keys and PBKDF2 cap.
    /// Stored directly to avoid cloning `KeysManager` on every decrypt call.
    enc_ctx: EncContext,
}

impl SamlDecryptor {
    /// Create a new SAML decryptor with the given key manager.
    pub fn new(keys_manager: KeysManager) -> Self {
        Self {
            enc_ctx: EncContext::new(keys_manager)
                .with_max_pbkdf2_iterations(DEFAULT_MAX_PBKDF2_ITERATIONS),
        }
    }

    /// Set the maximum XML-controlled PBKDF2 iteration count accepted during
    /// XML Encryption key derivation.
    ///
    /// The default comes from bergshamra. Set this lower for latency-sensitive
    /// services, or to `0` to reject PBKDF2-derived XML Encryption keys.
    pub fn set_max_pbkdf2_iterations(&mut self, max_iterations: u32) {
        self.enc_ctx.max_pbkdf2_iterations = max_iterations;
    }

    /// Return the configured XML Encryption PBKDF2 iteration cap.
    pub fn max_pbkdf2_iterations(&self) -> u32 {
        self.enc_ctx.max_pbkdf2_iterations
    }

    /// Decrypt a SAML EncryptedData element, returning the plaintext XML string.
    ///
    /// This is the typical path for decrypting EncryptedAssertion and EncryptedID
    /// elements, where the encrypted content is XML.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed encrypted XML, prohibited RSA-PKCS#1
    /// v1.5 key transport, missing keys, or cryptographic decryption failure.
    pub fn decrypt(&self, encrypted_xml: &str) -> Result<String, CryptoError> {
        reject_rsa_1_5(encrypted_xml)?;
        let plaintext = decrypt(&self.enc_ctx, encrypted_xml)?;
        Ok(plaintext)
    }

    /// Decrypt to raw bytes (for non-XML encrypted content).
    ///
    /// Use this when the encrypted content may not be valid XML.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed encrypted XML, prohibited RSA-PKCS#1
    /// v1.5 key transport, missing keys, or cryptographic decryption failure.
    pub fn decrypt_to_bytes(&self, encrypted_xml: &str) -> Result<Vec<u8>, CryptoError> {
        reject_rsa_1_5(encrypted_xml)?;
        let bytes = decrypt_to_bytes(&self.enc_ctx, encrypted_xml)?;
        Ok(bytes)
    }

    /// Get a reference to the underlying keys manager.
    pub fn keys_manager(&self) -> &KeysManager {
        &self.enc_ctx.keys_manager
    }
}

/// Reject XML Encryption documents that request RSA-PKCS#1 v1.5 key transport.
///
/// The document is parsed before key lookup so the prohibited algorithm fails
/// deterministically without exposing a padding-oracle-capable code path. Uses
/// `uppsala`'s zero-materialization compact scan so valid documents never
/// populate `view_cache`.
fn reject_rsa_1_5(encrypted_xml: &str) -> Result<(), CryptoError> {
    let doc = crate::xml::parse_secure(encrypted_xml)
        .map_err(|e| CryptoError::DecryptionError(format!("invalid encrypted XML: {e}")))?;
    let Some(root) = doc.document_element() else {
        return Ok(());
    };
    if doc.is_compact()
        && doc
            .resolve_namespace_id(crate::core::namespace::XMLENC_NS)
            .is_none()
    {
        return Ok(());
    }
    let mut methods = Vec::new();
    doc.scan_descendants_matching(
        root,
        2,
        Some(crate::core::namespace::XMLENC_NS),
        "EncryptionMethod",
        usize::MAX,
        &mut methods,
    );
    for node in methods {
        if doc.get_attribute(node, "Algorithm") == Some(RSA_1_5) {
            return Err(CryptoError::UnsupportedAlgorithm(
                "RSA-PKCS#1 v1.5 key transport is prohibited; use RSA-OAEP".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that RSA-PKCS#1 v1.5 is rejected before any key lookup.
    #[test]
    fn rejects_rsa_1_5_before_key_lookup() {
        let xml = r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/></xenc:EncryptedKey></xenc:EncryptedData>"#;
        let decryptor = SamlDecryptor::new(KeysManager::new());
        assert!(matches!(
            decryptor.decrypt(xml),
            Err(CryptoError::UnsupportedAlgorithm(_))
        ));
        assert!(matches!(
            decryptor.decrypt_to_bytes(xml),
            Err(CryptoError::UnsupportedAlgorithm(_))
        ));
    }
}
