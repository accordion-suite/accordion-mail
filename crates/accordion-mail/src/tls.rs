//! How much of another server's certificate counts, when Accordion connects
//! to send it mail (decision 44).
//!
//! Most mail servers have certificates nobody vouches for, so encryption
//! between them guards only against someone listening, and any certificate
//! will do. Three cases ask for more:
//!
//! - **A relay** gets a password, so its certificate has to be one an
//!   authority vouches for, for its name.
//! - **A domain with an MTA-STS policy** of `enforce` asks for the same of
//!   its servers (RFC 8461).
//! - **A domain whose DNS is signed** can name its servers' certificates in
//!   TLSA records (DANE, RFC 7672). Then the certificate has to match one,
//!   whoever vouches for it.

use std::io;
use std::sync::{Arc, OnceLock};

use accordion_module::internet::Tlsa;
use ring::digest::{SHA256, SHA512, digest};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

/// How much of a certificate counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    /// Any certificate: encryption only against someone listening.
    Any,
    /// One an authority this computer trusts vouches for, for the server's
    /// name.
    Valid,
    /// One that matches these TLSA records, which DNSSEC vouches for.
    Dane(Vec<Tlsa>),
}

/// How a connection to a server has to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Security {
    /// Whether it may go on in the clear when the server offers no
    /// encryption, or its encryption doesn't work.
    pub required: bool,
    pub check: Check,
}

impl Security {
    /// Encrypted where the other server offers it, as between most mail
    /// servers.
    pub(crate) const fn opportunistic() -> Self {
        Self {
            required: false,
            check: Check::Any,
        }
    }

    /// For servers that have to show they're who they say: relays, and
    /// those of a domain that asks for it.
    pub(crate) const fn valid() -> Self {
        Self {
            required: true,
            check: Check::Valid,
        }
    }

    /// For a server with signed TLSA records. When none of them is one SMTP
    /// can use, it still has to be encrypted (RFC 7672, section 2.2).
    pub(crate) fn dane(records: Vec<Tlsa>) -> Self {
        let usable: Vec<Tlsa> = records.into_iter().filter(is_usable).collect();
        Self {
            required: true,
            check: match usable.is_empty() {
                true => Check::Any,
                false => Check::Dane(usable),
            },
        }
    }
}

/// Whether SMTP can use a TLSA record: DANE-TA or DANE-EE, for the whole
/// certificate or its key, as it is or hashed.
fn is_usable(record: &Tlsa) -> bool {
    matches!(record.usage, 2 | 3) && record.selector <= 1 && record.matching <= 2
}

/// rustls's *ring* provider, which newer versions of it call deprecated.
/// The gateway's code says why Accordion keeps it for now.
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

/// Authorities trusted beside the computer's own, which only tests add.
static EXTRA_ROOTS: OnceLock<Vec<CertificateDer<'static>>> = OnceLock::new();

/// Trusts `root` too, as an authority the computer has. For tests, whose
/// stand-in servers have certificates from an authority of their own. Only
/// the first call counts.
#[doc(hidden)]
pub fn trust_for_tests(root: CertificateDer<'static>) {
    let _ = EXTRA_ROOTS.set(vec![root]);
}

/// The verifier for [`Check::Valid`], with the computer's authorities. It's
/// made once, since reading them takes a while.
fn valid_verifier() -> io::Result<Arc<dyn ServerCertVerifier>> {
    static VERIFIER: OnceLock<Result<Arc<rustls_platform_verifier::Verifier>, String>> =
        OnceLock::new();
    let made = VERIFIER.get_or_init(|| {
        let extra = EXTRA_ROOTS.get().cloned().unwrap_or_default();
        rustls_platform_verifier::Verifier::new_with_extra_roots(extra, provider())
            .map(Arc::new)
            .map_err(|err| err.to_string())
    });
    match made {
        Ok(verifier) => Ok(verifier.clone()),
        Err(why) => Err(io::Error::other(format!(
            "Accordion couldn't load the computer's certificates: {why}"
        ))),
    }
}

/// The client side of TLS, checking certificates as `check` says.
pub(crate) fn config(check: &Check) -> io::Result<ClientConfig> {
    let provider = provider();
    let verifier: Arc<dyn ServerCertVerifier> = match check {
        Check::Any => Arc::new(AnyCertificate(provider.clone())),
        Check::Valid => valid_verifier()?,
        Check::Dane(records) => Arc::new(DaneCertificate {
            records: records.clone(),
            provider: provider.clone(),
        }),
    };
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// Takes any certificate. Its signature over the handshake is still
/// checked, so the connection is with whoever holds its key.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12(&self.0, message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13(&self.0, message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Takes a certificate that TLSA records name (RFC 7672, section 3).
#[derive(Debug)]
struct DaneCertificate {
    records: Vec<Tlsa>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for DaneCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // DANE-EE names the server's own certificate, which is all that
        // counts: not its name, nor when it expires.
        if self
            .records
            .iter()
            .any(|record| record.usage == 3 && matches(record, end_entity))
        {
            return Ok(ServerCertVerified::assertion());
        }
        // DANE-TA names an authority, which the server sends with its
        // certificate. The chain has to lead to it, for the server's name.
        for authority in intermediates {
            if !self
                .records
                .iter()
                .any(|record| record.usage == 2 && matches(record, authority))
            {
                continue;
            }
            let mut roots = RootCertStore::empty();
            if roots.add(authority.clone().into_owned()).is_err() {
                continue;
            }
            let Ok(chain) =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                    .build()
            else {
                continue;
            };
            if chain
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
                .is_ok()
            {
                return Ok(ServerCertVerified::assertion());
            }
        }
        Err(rustls::Error::General(
            "the certificate doesn't match the server's TLSA records".to_owned(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12(&self.provider, message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13(&self.provider, message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Whether a TLSA record names `certificate`.
fn matches(record: &Tlsa, certificate: &CertificateDer<'_>) -> bool {
    let part = match record.selector {
        0 => certificate.as_ref(),
        1 => match x509_parser::parse_x509_certificate(certificate) {
            Ok((_, parsed)) => parsed.tbs_certificate.subject_pki.raw,
            Err(_) => return false,
        },
        _ => return false,
    };
    match record.matching {
        0 => part == record.data,
        1 => digest(&SHA256, part).as_ref() == record.data,
        2 => digest(&SHA512, part).as_ref() == record.data,
        _ => false,
    }
}

fn verify_tls12(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    signature: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    let algorithms = &provider.signature_verification_algorithms;
    rustls::crypto::verify_tls12_signature(message, cert, signature, algorithms)
}

fn verify_tls13(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    signature: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    let algorithms = &provider.signature_verification_algorithms;
    rustls::crypto::verify_tls13_signature(message, cert, signature, algorithms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(usage: u8, selector: u8, matching: u8, data: &[u8]) -> Tlsa {
        Tlsa {
            usage,
            selector,
            matching,
            data: data.to_vec(),
        }
    }

    #[test]
    fn names_certificates_by_their_hash_or_key() {
        let made = rcgen::generate_simple_self_signed(vec!["mx.example.com".into()]).unwrap();
        let der = made.cert.der().clone();
        let key = x509_parser::parse_x509_certificate(&der)
            .unwrap()
            .1
            .tbs_certificate
            .subject_pki
            .raw
            .to_vec();
        let other = rcgen::generate_simple_self_signed(vec!["mx.example.com".into()]).unwrap();
        for (selector, part) in [(0, der.to_vec()), (1, key)] {
            for (matching, data) in [
                (0, part.clone()),
                (1, digest(&SHA256, &part).as_ref().to_vec()),
                (2, digest(&SHA512, &part).as_ref().to_vec()),
            ] {
                let named = record(3, selector, matching, &data);
                assert!(matches(&named, &der), "{selector} {matching}");
                assert!(!matches(&named, other.cert.der()), "{selector} {matching}");
            }
        }
        // Hashes SMTP doesn't know name nothing.
        assert!(!matches(&record(3, 0, 3, &[]), &der));
    }

    #[test]
    fn needs_encryption_for_any_signed_record() {
        let ee = record(3, 1, 1, &[1; 32]);
        let pkix = record(1, 1, 1, &[1; 32]);
        assert_eq!(
            Security::dane(vec![ee.clone(), pkix.clone()]),
            Security {
                required: true,
                check: Check::Dane(vec![ee])
            }
        );
        // Records SMTP can't use still mean the server has encryption.
        assert_eq!(
            Security::dane(vec![pkix]),
            Security {
                required: true,
                check: Check::Any
            }
        );
    }
}
