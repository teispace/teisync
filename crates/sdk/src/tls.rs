//! TLS for every connection the SDK makes (design §7.5): rustls on aws-lc-rs, TLS 1.3 and 1.2, and the hybrid
//! post-quantum key exchange X25519MLKEM768 offered first, with X25519 beside it so a server without it costs no
//! extra round trip. Records already sealed in private spaces stay end-to-end encrypted either way; this guards
//! the transport (tokens, readable spaces, metadata) against record-now, decrypt-later.

use rustls::crypto::{CryptoProvider, aws_lc_rs};

/// The provider: aws-lc-rs with its default groups (X25519MLKEM768, X25519, P-256, P-384).
pub(crate) fn provider() -> CryptoProvider {
    aws_lc_rs::default_provider()
}

/// Installs [`provider`] as the process default, unless the host app installed one.
#[cfg(feature = "ws")]
pub(crate) fn install_default() {
    let _ = provider().install_default();
}

/// A client config trusting `roots`.
#[cfg(any(feature = "http", test))]
pub(crate) fn client_config(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    let builder = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|_| rustls::ClientConfig::builder());
    builder.with_root_certificates(roots).with_no_client_auth()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;

    use rustls::NamedGroup;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

    use super::*;

    const CA: &[u8] = include_bytes!("../tests/tls/ca.pem");
    const LEAF: &[u8] = include_bytes!("../tests/tls/leaf.pem");
    const KEY: &[u8] = include_bytes!("../tests/tls/leaf.key.pem");

    #[test]
    fn post_quantum_hybrid_is_offered_first() {
        let groups: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768), "{groups:?}");
        assert!(groups.contains(&NamedGroup::X25519), "a classical fallback stays");
    }

    /// A full handshake in memory between the SDK's client config and a server on the same provider: the hybrid
    /// group is what they agree on.
    #[test]
    fn the_handshake_negotiates_x25519mlkem768() {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(CA).unwrap()).unwrap();
        let client_cfg = Arc::new(client_config(roots));
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(LEAF).unwrap()],
                PrivateKeyDer::from_pem_slice(KEY).unwrap(),
            )
            .unwrap();
        let mut client = rustls::ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(server_cfg)).unwrap();
        let mut buf = Vec::new();
        for _ in 0..10 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            buf.clear();
            client.write_tls(&mut buf).unwrap();
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            buf.clear();
            server.write_tls(&mut buf).unwrap();
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        assert!(!client.is_handshaking());
        assert_eq!(
            client.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            server.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );
    }
}
