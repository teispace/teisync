//! TLS for every connection the SDK makes (design §7.5): rustls on aws-lc-rs, TLS 1.3 only, and the hybrid
//! post-quantum key exchange X25519MLKEM768 offered first, with X25519 beside it so a server without it costs no
//! extra round trip. Records already sealed in private spaces stay end-to-end encrypted either way; this guards
//! the transport (tokens, readable spaces, metadata) against record-now, decrypt-later.

use rustls::crypto::{CryptoProvider, KeyProvider, aws_lc_rs};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;

/// The provider: aws-lc-rs with its default groups (X25519MLKEM768, X25519, P-256, P-384), cipher suites and
/// signature algorithms, and without private keys. The SDK never presents a client certificate, so rustls's
/// private key parsing and signing stay out of the mobile libraries (about 11 KB of the compressed Android
/// library, #207).
pub(crate) fn provider() -> CryptoProvider {
    CryptoProvider { key_provider: &NoPrivateKeys, ..aws_lc_rs::default_provider() }
}

/// A key provider that loads no private keys.
#[derive(Debug)]
struct NoPrivateKeys;

impl KeyProvider for NoPrivateKeys {
    fn load_private_key(&self, _: PrivateKeyDer<'static>) -> Result<std::sync::Arc<dyn SigningKey>, rustls::Error> {
        Err(rustls::Error::General("teisync's TLS client loads no private keys".into()))
    }
}

/// A client config trusting `roots`, on [`provider`], TLS 1.3 only (design §7.5): a server or proxy that offers
/// only TLS 1.2 is refused. Never on the process-wide default provider
/// (`ClientConfig::builder`): that would link rustls's own aws-lc-rs provider, private keys and all, into the
/// mobile libraries.
pub(crate) fn client_config(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig, rustls::Error> {
    Ok(rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// A client config trusting the web PKI roots (the same on every platform).
pub(crate) fn web_pki_client_config() -> Result<rustls::ClientConfig, rustls::Error> {
    client_config(rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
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

    /// aws-lc-rs's defaults (cipher suites, groups, signature algorithms), with private keys refused.
    #[test]
    fn the_provider_is_aws_lc_rs_without_private_keys() {
        let (ours, theirs) = (provider(), aws_lc_rs::default_provider());
        assert_eq!(format!("{:?}", ours.cipher_suites), format!("{:?}", theirs.cipher_suites));
        assert_eq!(format!("{:?}", ours.kx_groups), format!("{:?}", theirs.kx_groups));
        assert_eq!(
            format!("{:?}", ours.signature_verification_algorithms),
            format!("{:?}", theirs.signature_verification_algorithms)
        );
        assert!(theirs.key_provider.load_private_key(PrivateKeyDer::from_pem_slice(KEY).unwrap()).is_ok());
        assert!(ours.key_provider.load_private_key(PrivateKeyDer::from_pem_slice(KEY).unwrap()).is_err());
    }

    /// A server on the same provider offering `versions`, with the test certificate.
    fn server_config(versions: &[&'static rustls::SupportedProtocolVersion]) -> rustls::ServerConfig {
        rustls::ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(LEAF).unwrap()],
                PrivateKeyDer::from_pem_slice(KEY).unwrap(),
            )
            .unwrap()
    }

    /// A full handshake in memory between the SDK's client config and `server_cfg`.
    fn handshake(
        server_cfg: rustls::ServerConfig,
    ) -> Result<(rustls::ClientConnection, rustls::ServerConnection), rustls::Error> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(CA).unwrap()).unwrap();
        let client_cfg = Arc::new(client_config(roots).unwrap());
        let mut client = rustls::ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap())?;
        let mut server = rustls::ServerConnection::new(Arc::new(server_cfg))?;
        let mut buf = Vec::new();
        for _ in 0..10 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            buf.clear();
            client.write_tls(&mut buf).unwrap();
            server.read_tls(&mut buf.as_slice()).unwrap();
            let refused = server.process_new_packets().err();
            buf.clear();
            server.write_tls(&mut buf).unwrap();
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets()?;
            if let Some(e) = refused {
                return Err(e);
            }
        }
        Ok((client, server))
    }

    /// The hybrid group is what the SDK and a TLS 1.3 server agree on.
    #[test]
    fn the_handshake_negotiates_x25519mlkem768() {
        let (client, server) = handshake(server_config(&[&rustls::version::TLS13])).unwrap();
        assert!(!client.is_handshaking());
        assert_eq!(client.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(
            client.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            server.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );
    }

    /// Design §7.5: TLS 1.3 only. A server (or a proxy in the way) that offers only TLS 1.2 is refused.
    #[test]
    fn a_tls_1_2_only_server_is_refused() {
        assert!(handshake(server_config(&[&rustls::version::TLS12])).is_err());
        let (client, _) = handshake(server_config(&[&rustls::version::TLS12, &rustls::version::TLS13])).unwrap();
        assert_eq!(client.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    }
}
