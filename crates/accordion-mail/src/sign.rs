//! A domain's key, and signing messages with it (DKIM), so other servers
//! can tell that the domain's own server sent them and that nothing
//! changed on the way.
//!
//! *ring* signs. It can't make RSA keys, so the `rsa` crate makes them, and
//! does nothing else with a private one.

use base64ct::{Base64, Encoding};
use getrandom::SysRng;
use mail_auth::crypto::{Algorithm, CryptoError, Sha256, SigningKey};
use mail_auth::dkim::DkimSigner;
use mail_auth::headers::{HeaderWriter, Writable, Writer};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rsa::PrivateKey;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};

/// What other servers accept everywhere. Some still refuse longer keys.
const KEY_BITS: usize = 2048;

/// The headers a signature covers.
const SIGNED: [&str; 10] = [
    "From",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "References",
    "MIME-Version",
    "Content-Type",
];

#[derive(Debug, thiserror::Error)]
#[error("the signing key doesn't work: {0}")]
pub(crate) struct KeyError(String);

/// A domain's key.
#[derive(Clone)]
pub(crate) struct DomainKey {
    /// The name its public half is published under, such as `acc7f2kq` in
    /// `acc7f2kq._domainkey.example.com`. Random, so two servers can sign
    /// for one domain.
    pub selector: String,
    /// PKCS#8, as DER.
    pub private: Vec<u8>,
    /// The public half, as DNS has it: base64 of the DER.
    pub public: String,
}

impl DomainKey {
    /// Makes a new key, which takes a second or so.
    pub(crate) async fn generate() -> Result<Self, KeyError> {
        tokio::task::spawn_blocking(Self::make)
            .await
            .map_err(|err| KeyError(err.to_string()))?
    }

    fn make() -> Result<Self, KeyError> {
        let problem = |err: &dyn std::fmt::Display| KeyError(err.to_string());
        let key = PrivateKey::new(&mut SysRng, KEY_BITS).map_err(|err| problem(&err))?;
        let private = key.to_pkcs8_der().map_err(|err| problem(&err))?;
        let public = key
            .to_public_key()
            .to_public_key_der()
            .map_err(|err| problem(&err))?;
        let mut random = [0; 5];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|err| problem(&err))?;
        let letters = b"abcdefghjkmnpqrstuvwxyz23456789";
        let selector = random
            .iter()
            .map(|byte| char::from(letters[usize::from(*byte) % letters.len()]));
        Ok(Self {
            selector: "acc".chars().chain(selector).collect(),
            private: private.as_bytes().to_vec(),
            public: Base64::encode_string(public.as_bytes()),
        })
    }

    /// What the record at its name says.
    pub(crate) fn record(&self) -> String {
        format!("v=DKIM1; k=rsa; p={}", self.public)
    }

    /// `message` with a signature for `domain` in front.
    pub(crate) fn sign(&self, domain: &str, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        let key = RsaKeyPair::from_pkcs8(&self.private).map_err(|err| KeyError(err.to_string()))?;
        let signature = DkimSigner::from_key(Key(key))
            .domain(domain)
            .selector(self.selector.as_str())
            .headers(SIGNED)
            .sign(message)
            .map_err(|err| KeyError(err.to_string()))?;
        let mut signed = signature.to_header().into_bytes();
        signed.extend_from_slice(message);
        Ok(signed)
    }
}

/// *ring*'s key, as mail-auth asks for one.
struct Key(RsaKeyPair);

/// What gets signed, put together, since *ring* takes it in one piece.
struct Input(Vec<u8>);

impl Writer for Input {
    fn write(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

impl SigningKey for Key {
    type Hasher = Sha256;

    fn sign(&self, input: impl Writable) -> mail_auth::Result<Vec<u8>> {
        let mut message = Input(Vec::new());
        input.write(&mut message);
        let mut signature = vec![0; self.0.public().modulus_len()];
        self.0
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                &message.0,
                &mut signature,
            )
            .map_err(|err| mail_auth::Error::Crypto(CryptoError::Library(err.to_string())))?;
        Ok(signature)
    }

    fn algorithm(&self) -> Algorithm {
        Algorithm::RsaSha256
    }
}

/// A message as it's sent: every line ends in CR LF. A bare one of either
/// could end a message early for some servers, and start another.
pub(crate) fn with_whole_lines(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 2);
    let mut bytes = message.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\r' => {
                bytes.next_if_eq(&b'\n');
                out.extend_from_slice(b"\r\n");
            }
            b'\n' => out.extend_from_slice(b"\r\n"),
            byte => out.push(byte),
        }
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ends_every_line_alike() {
        assert_eq!(
            with_whole_lines(b"A: b\r\n\r\none\n.\r\ntwo\r.\r\r\nthree"),
            b"A: b\r\n\r\none\r\n.\r\ntwo\r\n.\r\n\r\nthree\r\n"
        );
    }
}
