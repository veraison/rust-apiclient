// Copyright 2022-2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::multiple_crate_versions)]

use std::{fs::File, io::Read, path::PathBuf, time::Duration};

use http_cache_reqwest::{CacheMode, HttpCacheOptions};

#[cfg(any(feature = "disk-caching", feature = "memory-caching"))]
use http_cache_reqwest::{Cache, HttpCache};

#[cfg(feature = "disk-caching")]
use http_cache_reqwest::CACacheManager;

#[cfg(feature = "memory-caching")]
use http_cache_reqwest::{MokaCache, MokaManager};

use reqwest::ClientBuilder;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{
        aws_lc_rs::{self, kx_group},
        verify_tls12_signature, verify_tls13_signature, CryptoProvider,
    },
    DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use rustls_pki_types::{pem::PemObject, CertificateDer, ServerName, UnixTime};

use http::Extensions;
use reqwest_middleware::Result as MiddlewareResult;
use reqwest_middleware::{ClientWithMiddleware, Middleware, Next};
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::{
    auth::{Authenticator, NullAuthenticator},
    Error,
};

/// Timeout applied to every HTTP request unless overridden with [ConfigureHttp::with_timeout].
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Returns a rustls [CryptoProvider] backed by `aws-lc-rs` that prioritizes RFC 10024
/// post-quantum hybrid ML-KEM key exchange groups (`X25519MLKEM768`, `SECP256R1MLKEM768`)
/// ahead of `SECP384R1` classical fallback (excluding 128-bit classical `X25519` and `SECP256R1`).
///
/// Note: `rustls` 0.23's `aws_lc_rs` provider does not yet expose `SecP384r1MLKEM1024`;
/// `X25519MLKEM768` and `SECP256R1MLKEM768` both interoperate with Veraison's Go 1.27
/// HTTPS frontends.
pub fn default_pqc_crypto_provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::SECP384R1,
    ];
    provider
}

#[derive(Debug)]
struct NoCertificateVerification {
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

struct AuthenticationMiddleware {
    authenticator: Arc<Mutex<Box<dyn Authenticator + Send>>>,
}

#[async_trait::async_trait]
impl Middleware for AuthenticationMiddleware {
    async fn handle(
        &self,
        mut request: reqwest::Request,
        extensions: &mut Extensions,
        next: Next<'_>,
    ) -> MiddlewareResult<reqwest::Response> {
        let header = self
            .authenticator
            .lock()
            .await
            .encode_header()
            .await
            .map_err(reqwest_middleware::Error::middleware)?;

        if !header.is_empty() {
            request.headers_mut().insert(
                reqwest::header::AUTHORIZATION,
                header
                    .parse::<reqwest::header::HeaderValue>()
                    .map_err(|error| {
                        reqwest_middleware::Error::middleware(std::io::Error::other(
                            error.to_string(),
                        ))
                    })?,
            );
        }

        next.run(request, extensions).await
    }
}

/// This trait is shared and implemented by all "Builder" objects that include an HTTP client.
pub trait ConfigureHttp: Sized {
    /// Use this method to add a custom root certificate.  For example, this can be used to connect
    /// to a server whose certificate is signed by a CA which is not present in (and does not need to be added to)
    /// the system's trust anchor store. This method may be called multiple times to add several
    /// root certificates.
    fn with_root_certificate(self, v: PathBuf) -> Self;

    /// Use this method to bypass certificate validation.
    fn no_check_certificate(self) -> Self;

    /// Use this method to build a client with client-side caching enabled using local disk storage.
    /// Pass in the path to the folder on the local system that should be used for the cache.
    /// Default caching mode and options will also be applied.
    /// You may override these by calling [ConfigureHttp::with_cache_mode] and/or
    /// [ConfigureHttp::with_http_cache_options] during the build.
    /// NOTE: This is a convenience method. It is functionally equivalent to [ConfigureHttp::with_disk_cache],
    /// but avoids the need for the caller to construct the full cache manager object. The caller only supplies the file path.
    #[cfg(feature = "disk-caching")]
    fn with_default_disk_cache(self, v: PathBuf) -> Self {
        self.with_disk_cache(CACacheManager::new(v, true))
    }

    /// Use this method to build a client with client-side caching enabled using local disk storage.
    /// Pass in the path to the folder on the local system that should be used for the cache.
    /// Default caching mode and options will also be applied.
    /// You may override these by calling [ConfigureHttp::with_cache_mode] and/or
    /// [ConfigureHttp::with_http_cache_options] during the build.
    #[cfg(feature = "disk-caching")]
    fn with_disk_cache(self, v: CACacheManager) -> Self;

    /// Use this method to build a client with client-side caching enabled using local memory.
    /// In-memory caching is implemented using [http_cache_reqwest::MokaManager].
    /// This default option will create the cache manager automatically, with capacity for the given number of entries.
    /// For finer control of the cache behaviour, the caller can construct a custom cache manager and configure it
    /// with [ConfigureHttp::with_memory_cache].
    /// Default caching mode and options will also be applied.
    /// You may override these by calling [ConfigureHttp::with_cache_mode] and/or
    /// [ConfigureHttp::with_http_cache_options] during the build.
    /// NOTE: This is a convenience method. It is functionally equivalent to [ConfigureHttp::with_memory_cache],
    /// but avoids the need for the caller to construct the full cache manager object.
    #[cfg(feature = "memory-caching")]
    fn with_default_memory_cache(self, v: u64) -> Self {
        self.with_memory_cache(MokaManager::new(MokaCache::new(v)))
    }

    /// Use this method to build a client with client-side caching enabled using local memory.
    /// In-memory caching is implemented using [http_cache_reqwest::MokaManager], which the caller must configure.
    /// Default caching mode and options will also be applied.
    /// You may override these by calling [ConfigureHttp::with_cache_mode] and/or
    /// [ConfigureHttp::with_http_cache_options] during the build.
    #[cfg(feature = "memory-caching")]
    fn with_memory_cache(self, v: MokaManager) -> Self;

    /// Use this method to override the default cache mode.
    /// NOTE: This method is only effective in combination with [ConfigureHttp::with_disk_cache] or
    /// [ConfigureHttp::with_memory_cache].
    fn with_cache_mode(self, v: CacheMode) -> Self;

    /// Use this method to override the default HTTP caching options.
    /// NOTE: This method is only effective in combination with [ConfigureHttp::with_disk_cache] or
    /// [ConfigureHttp::with_memory_cache].
    fn with_http_cache_options(self, v: HttpCacheOptions) -> Self;

    /// Use this method to override the timeout applied to every request made by the client,
    /// which defaults to [DEFAULT_TIMEOUT]. The timeout covers the whole request, from
    /// connecting until the response body has been read.
    fn with_timeout(self, v: Duration) -> Self;
}

/// A common builder for all HTTP client objects used in this crate.
/// The common builder allows for the configuration of custom TLS root certificates along with
/// middleware layers for client-side caching and authentication.
pub(crate) struct HttpClientBuilder {
    authenticator: Box<dyn Authenticator + Send>,
    root_certificates: Vec<PathBuf>,
    no_check_certificate: bool,
    #[cfg(feature = "disk-caching")]
    disk_cache: Option<CACacheManager>,
    #[cfg(feature = "memory-caching")]
    memory_cache: Option<MokaManager>,
    cache_mode: Option<CacheMode>,
    http_cache_options: Option<HttpCacheOptions>,
    timeout: Duration,
}

impl ConfigureHttp for HttpClientBuilder {
    fn with_root_certificate(mut self, v: PathBuf) -> HttpClientBuilder {
        self.root_certificates.push(v);
        self
    }

    fn no_check_certificate(mut self) -> HttpClientBuilder {
        self.no_check_certificate = true;
        self
    }

    #[cfg(feature = "disk-caching")]
    fn with_disk_cache(mut self, v: CACacheManager) -> HttpClientBuilder {
        self.disk_cache = Some(v);
        self
    }

    #[cfg(feature = "memory-caching")]
    fn with_memory_cache(mut self, v: MokaManager) -> HttpClientBuilder {
        self.memory_cache = Some(v);
        self
    }

    fn with_cache_mode(mut self, v: CacheMode) -> HttpClientBuilder {
        self.cache_mode = Some(v);
        self
    }

    fn with_http_cache_options(mut self, v: HttpCacheOptions) -> HttpClientBuilder {
        self.http_cache_options = Some(v);
        self
    }

    fn with_timeout(mut self, v: Duration) -> HttpClientBuilder {
        self.timeout = v;
        self
    }
}

impl HttpClientBuilder {
    /// default constructor
    pub fn new() -> Self {
        Self {
            authenticator: Box::new(NullAuthenticator),
            root_certificates: Vec::new(),
            no_check_certificate: false,
            #[cfg(feature = "disk-caching")]
            disk_cache: None,
            #[cfg(feature = "memory-caching")]
            memory_cache: None,
            cache_mode: None,
            http_cache_options: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    pub fn with_authenticator<A>(mut self, authenticator: A) -> Self
    where
        A: Authenticator + Send + 'static,
    {
        self.authenticator = Box::new(authenticator);
        self
    }

    fn build_tls_config(&self) -> Result<rustls::ClientConfig, Error> {
        let provider = Arc::new(default_pqc_crypto_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::ConfigError(format!("failed to configure TLS versions: {e}")))?;

        let mut tls_config = if self.no_check_certificate {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerification {
                    supported: provider.signature_verification_algorithms,
                }))
                .with_no_client_auth()
        } else {
            let mut root_store = RootCertStore::empty();
            let native_certs = rustls_native_certs::load_native_certs();
            for cert in native_certs.certs {
                let _ = root_store.add(cert);
            }

            for root_cert in &self.root_certificates {
                let mut buf = Vec::new();
                File::open(root_cert)?.read_to_end(&mut buf)?;
                let mut added = 0usize;
                for cert_res in CertificateDer::pem_slice_iter(&buf) {
                    let cert = cert_res.map_err(|e| {
                        Error::ConfigError(format!(
                            "failed to parse certificate in {:?}: {e}",
                            root_cert
                        ))
                    })?;
                    root_store.add(cert).map_err(|e| {
                        Error::ConfigError(format!(
                            "failed to add certificate from {:?}: {e}",
                            root_cert
                        ))
                    })?;
                    added += 1;
                }
                if added == 0 {
                    return Err(Error::ConfigError(format!(
                        "no certificates found in {:?}",
                        root_cert
                    )));
                }
            }

            builder
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };

        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(tls_config)
    }

    /// Instantiate the client with the desired configuration.
    pub fn build(self) -> Result<ClientWithMiddleware, Error> {
        let tls_config = self.build_tls_config()?;
        let http_client_builder: ClientBuilder = reqwest::ClientBuilder::new();

        let http_client = http_client_builder
            .tls_backend_preconfigured(tls_config)
            .timeout(self.timeout)
            .build()?;

        // Now add any required middleware to the client
        // Authentication runs before caching so authenticated requests are cached consistently.
        let authentication = AuthenticationMiddleware {
            authenticator: Arc::new(Mutex::new(self.authenticator)),
        };

        #[allow(unused_mut)]
        let mut middleware_builder =
            reqwest_middleware::ClientBuilder::new(http_client).with(authentication);

        // Add memory caching middleware if configured
        #[cfg(feature = "memory-caching")]
        if let Some(moka_mgr) = self.memory_cache {
            let options = self.http_cache_options.clone().unwrap_or_default();
            middleware_builder = middleware_builder.with(Cache(HttpCache {
                mode: self.cache_mode.unwrap_or(CacheMode::Default),
                manager: moka_mgr,
                options,
            }))
        }

        // Add disk caching middleware if configured (via a root path for the cache)
        #[cfg(feature = "disk-caching")]
        if let Some(ca_mgr) = self.disk_cache {
            let options = self.http_cache_options.clone().unwrap_or_default();
            middleware_builder = middleware_builder.with(Cache(HttpCache {
                mode: self.cache_mode.unwrap_or(CacheMode::Default),
                manager: ca_mgr,
                options,
            }))
        }

        Ok(middleware_builder.build())
    }
}

impl Default for HttpClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{crypto::SupportedKxGroup, NamedGroup, ServerConfig};
    use rustls_pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    const TEST_CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIB2jCCAWCgAwIBAgIURDRDmzLvKfUJ8UBhdOzVPZCdgWgwCgYIKoZIzj0EAwIw\n\
GzEZMBcGA1UEAwwQVmVyYWlzb24gVGVzdCBDQTAgFw0yNjEyMjExNzEyNTFaGA8y\n\
MDUxMDgxMjE3MTI1MVowGzEZMBcGA1UEAwwQVmVyYWlzb24gVGVzdCBDQTB2MBAG\n\
ByqGSM49AgEGBSuBBAAiA2IABJazKcIdxWqtCS1AOfTPSb5QQ9VTbi+mrfZi3PsP\n\
/LglVPTYPRIbK3xRuTmd4XiSzh3bw2CmJYFgkHH6PLC9fC+f9MwSwwUnppo061/6\n\
7h1w1LtDpNaHWYgjGe+f0yKGBKNjMGEwHQYDVR0OBBYEFH2EHV6siGj2j1AqsEKj\n\
bJ2+RTg9MB8GA1UdIwQYMBaAFH2EHV6siGj2j1AqsEKjbJ2+RTg9MA8GA1UdEwEB\n\
/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA2gAMGUCMH4mBU1j\n\
zvXRI8bBoaB8TP8Zx3vVtDsmTqhTQEX17gL9St/h6kcQ6DWCbChCjDIKPAIxAN1+\n\
/hxXEFjKNg/vZl1S+Gty+LVydCJIlpriWFfKAdn0efSGLY8LwTPAHDQGt3HW1Q==\n\
-----END CERTIFICATE-----\n";

    const TEST_SERVER_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIICBDCCAYmgAwIBAgIUBExBDoIqi40GK5cQ6Q4R9N/BD+cwCgYIKoZIzj0EAwIw\n\
GzEZMBcGA1UEAwwQVmVyYWlzb24gVGVzdCBDQTAgFw0yNjEyMjExNzEyNTFaGA8y\n\
MDUxMDgxMjE3MTI1MVowFDESMBAGA1UEAwwJbG9jYWxob3N0MHYwEAYHKoZIzj0C\n\
AQYFK4EEACIDYgAEAEJx2Tm/WHzFgijEIDv/0fKUasopqMugK91gq7ZqrV/E1Qo/\n\
agLA21fbPO4AW8KAvqSc5eagox5md/sxFyQoBBZ9Rs12hW6YWtNsJ6/eX//Tecuo\n\
LWIYhVDWQ9Uc5QD9o4GSMIGPMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeA\n\
MBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAA\n\
ATAdBgNVHQ4EFgQUHr9kO4rWaetHj2Z9uEhUlLuyhKMwHwYDVR0jBBgwFoAUfYQd\n\
XqyIaPaPUCqwQqNsnb5FOD0wCgYIKoZIzj0EAwIDaQAwZgIxAKf2Ss4MVSKmYrRP\n\
s9KOVxuv9zl4a5JKLnd3BvegW/SNY7gOz3ygJl9UVHY4UJkkiQIxANXqODLyamQp\n\
0JwVYjqGl1s3SEnI3BTCOebpGuUiex2/3ICHEf2S9B+wkCciNTjE/g==\n\
-----END CERTIFICATE-----\n";

    const TEST_SERVER_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAKL2dTsymJ9j4EkS+z\n\
IY161cRUAsy0BtMZZFKa61/bBgbmC4HN5Wxwh9c19E4DE5ahZANiAAQAQnHZOb9Y\n\
fMWCKMQgO//R8pRqyimoy6Ar3WCrtmqtX8TVCj9qAsDbV9s87gBbwoC+pJzl5qCj\n\
HmZ3+zEXJCgEFn1GzXaFbpha02wnr95f/9N5y6gtYhiFUNZD1RzlAP0=\n\
-----END PRIVATE KEY-----\n";

    async fn spawn_tls_test_server(
        kx_groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> (
        u16,
        tempfile::NamedTempFile,
        tokio::task::JoinHandle<Option<NamedGroup>>,
    ) {
        let mut cert_file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut cert_file, TEST_CA_CERT_PEM.as_bytes()).unwrap();

        let certs = CertificateDer::pem_slice_iter(TEST_SERVER_CERT_PEM.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY_PEM.as_bytes()).unwrap();

        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = kx_groups;

        let mut server_config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = tokio::spawn(async move {
            let (tcp_stream, _) = listener.accept().await.ok()?;
            let mut tls_stream = acceptor.accept(tcp_stream).await.ok()?;
            let group = tls_stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name());
            let mut buf = [0u8; 512];
            let _ = tls_stream.read(&mut buf).await;
            let _ = tls_stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = tls_stream.shutdown().await;
            group
        });

        (port, cert_file, handle)
    }

    #[test]
    fn timeout_defaults_to_15_seconds_and_is_configurable() {
        assert_eq!(DEFAULT_TIMEOUT, Duration::from_secs(15));
        assert_eq!(HttpClientBuilder::new().timeout, DEFAULT_TIMEOUT);
        assert_eq!(
            HttpClientBuilder::new()
                .with_timeout(Duration::from_secs(60))
                .timeout,
            Duration::from_secs(60)
        );
    }

    #[test]
    fn pqc_crypto_provider_prioritizes_hybrid_mlkem_with_p384_fallback() {
        let provider = default_pqc_crypto_provider();
        let names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::secp384r1,
            ]
        );
    }

    #[tokio::test]
    async fn tls_client_negotiates_x25519mlkem768_hybrid() {
        let (port, cert_file, server_handle) =
            spawn_tls_test_server(vec![kx_group::X25519MLKEM768, kx_group::SECP384R1]).await;

        let client = HttpClientBuilder::new()
            .with_root_certificate(cert_file.path().to_path_buf())
            .build()
            .unwrap();

        let resp = client
            .get(format!("https://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            server_handle.await.unwrap(),
            Some(NamedGroup::X25519MLKEM768)
        );
    }

    #[tokio::test]
    async fn tls_client_negotiates_secp256r1mlkem768_hybrid() {
        let (port, cert_file, server_handle) =
            spawn_tls_test_server(vec![kx_group::SECP256R1MLKEM768]).await;

        let client = HttpClientBuilder::new()
            .with_root_certificate(cert_file.path().to_path_buf())
            .build()
            .unwrap();

        let resp = client
            .get(format!("https://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            server_handle.await.unwrap(),
            Some(NamedGroup::secp256r1MLKEM768)
        );
    }

    #[tokio::test]
    async fn tls_client_falls_back_to_secp384r1_and_rejects_classical_p256_x25519_only() {
        let (p384_port, cert_file, p384_handle) =
            spawn_tls_test_server(vec![kx_group::SECP384R1]).await;

        let client = HttpClientBuilder::new()
            .with_root_certificate(cert_file.path().to_path_buf())
            .build()
            .unwrap();

        let resp = client
            .get(format!("https://127.0.0.1:{p384_port}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(p384_handle.await.unwrap(), Some(NamedGroup::secp384r1));

        let (p256_port, _cert_file2, p256_handle) =
            spawn_tls_test_server(vec![kx_group::SECP256R1, kx_group::X25519]).await;

        let err = client
            .get(format!("https://127.0.0.1:{p256_port}/"))
            .send()
            .await;
        assert!(
            err.is_err(),
            "classical P-256/X25519-only server should be rejected"
        );
        assert_eq!(p256_handle.await.unwrap(), None);
    }
}
