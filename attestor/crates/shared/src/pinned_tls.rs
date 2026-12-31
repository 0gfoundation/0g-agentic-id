//! TLS that trusts an attested public key instead of a certificate authority.
//!
//! The peers here — KMS nodes, the verifier — are TEEs serving self-signed certificates.
//! No CA vouches for them and none should: what a caller checks is that the certificate's
//! public key is the one the peer's attestation committed to, which is a stronger statement
//! than any issuer can make. So this **replaces** certificate-authority validation rather
//! than adding to it.
//!
//! The distinction matters because the obvious alternatives are both wrong. Leaving the
//! default verifier in place fails outright, since nothing will ever chain a self-signed
//! certificate to a root. Reaching for `danger_accept_invalid_certs` makes it connect and
//! checks nothing, which is the hole this exists to close.
//!
//! What is deliberately *not* checked: the certificate's name, dates and chain. A name means
//! whatever its issuer decided it means, and there is no issuer. The identity being
//! established is the key, and the key is checked exactly.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// The cryptography of every connection this process opens: it offers the hybrid
/// key exchange X25519MLKEM768 first and X25519 to a peer that does not know it.
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Makes [`provider`] the default of the process. Each program calls it before it
/// opens a connection: an HTTP client made before that has the older key exchange.
pub fn install() {
    let _ = Arc::unwrap_or_clone(provider()).install_default();
    let first = rustls::crypto::CryptoProvider::get_default()
        .and_then(|p| p.kx_groups.first())
        .map(|g| g.name());
    tracing::info!(key_exchange = ?first, "TLS of outgoing connections");
}

/// Accepts a peer only when its certificate carries one of the expected public keys.
#[derive(Debug)]
pub struct PinnedKeys {
    /// sha256 of each acceptable SubjectPublicKeyInfo, lowercase hex without `0x`.
    ///
    /// A set rather than one value, because an app's nodes legitimately hold different
    /// keys: a `local` key is derived from each node's own signer, so a cluster has one
    /// per node. Any of them answering is equally correct, and the caller has no reason
    /// to care which did.
    expected: Vec<String>,
    /// Rustls still has to verify the handshake signature — that the peer holds the
    /// private key for the certificate it presented. Delegated to the stock
    /// implementation, since only the trust decision is ours to change.
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedKeys {
    /// `expected` are sha256 hashes of SubjectPublicKeyInfo, with or without `0x`.
    pub fn new(expected: impl IntoIterator<Item = String>) -> Self {
        Self {
            expected: expected
                .into_iter()
                .map(|k| k.trim_start_matches("0x").to_lowercase())
                .collect(),
            provider: provider(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.expected.is_empty()
    }
}

/// sha256 of a certificate's SubjectPublicKeyInfo, lowercase hex.
///
/// The SPKI is the DER structure that carries the algorithm and the key together, which is
/// what `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256`
/// hashes and what `curl --pinnedpubkey` compares — so a value produced here can be checked
/// by hand with tools nobody has to trust us about.
pub fn spki_sha256(cert: &CertificateDer<'_>) -> Result<String, TlsError> {
    use x509_parser::prelude::*;
    let (_, parsed) = X509Certificate::from_der(cert.as_ref())
        .map_err(|e| TlsError::General(format!("cannot parse peer certificate: {e}")))?;
    let spki = parsed.tbs_certificate.subject_pki.raw;
    Ok(hex::encode(Sha256::digest(spki)))
}

impl ServerCertVerifier for PinnedKeys {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // An empty pin set would accept everything, which is worse than not connecting:
        // the caller would believe a check happened. Refuse instead.
        if self.expected.is_empty() {
            return Err(TlsError::General(
                "no attested key to pin against — refusing rather than accepting any peer".into(),
            ));
        }
        let got = spki_sha256(end_entity)?;
        if self.expected.iter().any(|e| *e == got) {
            Ok(ServerCertVerified::assertion())
        } else {
            // Name the key that was offered. Diagnosing a pin failure means comparing it
            // against what the verifier published, and a message that omits it forces the
            // reader to reproduce the handshake by hand to learn the first half.
            Err(TlsError::General(format!(
                "peer's TLS key 0x{got} is not among the {} attested for this app — \
                 refusing: something is answering that this app's attestation does not vouch for",
                self.expected.len()
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A rustls config that accepts only peers holding one of `expected`.
///
/// Shared by the HTTP client below and by gRPC, so both hops decide trust the same way
/// and cannot drift into two conventions.
pub fn client_config(expected: impl IntoIterator<Item = String>) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports the TLS protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedKeys::new(expected)))
        .with_no_client_auth()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_normalised_so_a_0x_prefix_or_capitals_do_not_miss() {
        let p = PinnedKeys::new(vec!["0xAABB".to_string(), "ccdd".to_string()]);
        assert_eq!(p.expected, vec!["aabb", "ccdd"]);
    }

    #[test]
    fn an_empty_pin_set_is_recognisable_rather_than_silently_permissive() {
        assert!(PinnedKeys::new(Vec::new()).is_empty());
    }

    use rustls::crypto::{aws_lc_rs, ring, CryptoProvider};
    use rustls::pki_types::{pem::PemObject, PrivateKeyDer};
    use rustls::NamedGroup;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn only_hybrid() -> CryptoProvider {
        CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
            ..aws_lc_rs::default_provider()
        }
    }

    /// Answers every request with 200, over TLS with `crypto` alone.
    async fn server(crypto: CryptoProvider) -> (String, String) {
        let cert = CertificateDer::from_pem_slice(include_bytes!("../testdata/tls-a.cert.pem"));
        let key = PrivateKeyDer::from_pem_slice(include_bytes!("../testdata/tls-a.key.pem"));
        let cert = cert.unwrap();
        let pin = spki_sha256(&cert).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(crypto))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.unwrap())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let _ = tls.read(&mut [0u8; 4096]).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await;
                    let _ = tls.shutdown().await;
                }
            }
        });
        (url, pin)
    }

    async fn asked(client: reqwest::Client, url: &str) -> Result<u16, reqwest::Error> {
        client.get(url).send().await.map(|r| r.status().as_u16())
    }

    fn pinned(pin: &str) -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .use_preconfigured_tls(client_config([pin.to_string()]))
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn a_pinned_client_reaches_a_server_that_takes_only_the_hybrid_key_exchange() {
        let (url, pin) = server(only_hybrid()).await;
        assert_eq!(asked(pinned(&pin), &url).await.unwrap(), 200);
        assert!(asked(pinned(&"0".repeat(64)), &url).await.is_err(), "another key");
    }

    #[tokio::test]
    async fn a_pinned_client_reaches_a_server_that_does_not_know_the_hybrid_one() {
        let (url, pin) = server(ring::default_provider()).await;
        assert_eq!(asked(pinned(&pin), &url).await.unwrap(), 200);
    }

    #[tokio::test]
    async fn after_install_an_ordinary_client_has_the_hybrid_key_exchange() {
        install();
        let groups = &CryptoProvider::get_default().unwrap().kx_groups;
        assert_eq!(groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(groups.iter().any(|g| g.name() == NamedGroup::X25519));
        for crypto in [only_hybrid(), ring::default_provider()] {
            let (url, _) = server(crypto).await;
            let client = reqwest::Client::builder()
                .no_proxy()
                .use_rustls_tls()
                .danger_accept_invalid_certs(true)
                .build()
                .unwrap();
            assert_eq!(asked(client, &url).await.unwrap(), 200);
        }
    }

    #[test]
    fn every_program_installs_it_before_it_reads_its_settings() {
        for main in [
            include_str!("../../api/src/main.rs"),
            include_str!("../../indexer/src/main.rs"),
            include_str!("../../worker/src/main.rs"),
        ] {
            let at = main.find("pinned_tls::install();").expect("installed");
            assert!(at < main.find("Config::from_env()").unwrap());
        }
    }
}
