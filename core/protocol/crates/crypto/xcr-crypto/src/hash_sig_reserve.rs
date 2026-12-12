//! Reserved hash-signature verifier (`CLAIM-SAFE-04a`). Not active.
//!
//! Key rotation stays refused on every network until the existing signalled-deployment
//! switch. This verifier does not sign transactions and accepts no signature.

/// Verifies a hash-based signature. Always rejects: the verifier is not active.
pub fn verify_hash_signature(_public_key: &[u8], _message: &[u8], _signature: &[u8]) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_signature_verifier_rejects_every_signature() {
        assert!(!verify_hash_signature(&[1; 32], b"pay", &[2; 64]));
        assert!(!verify_hash_signature(&[], &[], &[]));
        assert!(!verify_hash_signature(&[0xff; 64], b"rotate", &[0xab; 128]));
    }
}
