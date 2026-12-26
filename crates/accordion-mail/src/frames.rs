//! What the server and the receiver in the sandbox say to each other
//! ([`crate::incoming`] and [`crate::smtp_in`]).
//!
//! The receiver's standard input is one end of a local socket, and the
//! server holds the other. The server passes on what the other mail server
//! sends, and sends back what the receiver writes, so encryption, and the
//! certificate's key, stay with the server. The receiver asks the server
//! for whatever it needs: who an address belongs to, lookups for checking
//! where a message comes from, and keeping a message.
//!
//! Each frame is a byte saying what it is, its length in four bytes, then
//! its contents.

use std::io::{self, Read, Write};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// The most a frame can hold: a whole message, with room for its envelope.
pub(crate) const MAX_FRAME: usize = 80 * 1024 * 1024;

/// What the server tells the receiver.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ToReceiver {
    /// First, about the connection.
    Hello(Hello),
    /// What the other mail server sent.
    Data(Vec<u8>),
    /// The other mail server hung up.
    Closed,
    /// Encryption started, with this TLS version, or failed.
    Encrypted(Option<String>),
    /// The answer to the last question.
    Answer(Answer),
}

/// What the receiver tells the server.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FromReceiver {
    /// Something to write to the other mail server.
    Send(Vec<u8>),
    /// Write this reply to STARTTLS, then start encryption at once. The two
    /// go together so the server reads nothing in between: the other
    /// server's first TLS message can follow the reply straight away.
    Encrypt(Vec<u8>),
    Ask(Ask),
    /// Keep this message, for these addresses.
    Deliver(Envelope, Vec<u8>),
}

/// About the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Hello {
    /// The other mail server's address.
    pub client: IpAddr,
    /// The names its address has, from DNS.
    pub names: Vec<String>,
    /// This server's name, such as `mail.home.example.com`.
    pub host: String,
    /// Whether encryption can start.
    pub encrypt: bool,
    /// The largest message taken, in bytes.
    pub size: u64,
    /// A mail app sending, which signs in first, rather than another
    /// server delivering ([`crate::submission`]). Its messages aren't
    /// checked for where they come from.
    #[serde(default)]
    pub submission: bool,
    /// The TLS version, when encrypted from the start, as on port 465.
    #[serde(default)]
    pub encrypted: Option<String>,
    /// Whether a mail app can sign in without encryption: only from this
    /// computer, on a developer's own port.
    #[serde(default)]
    pub plain_sign_in: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub(crate) enum Ask {
    /// Whether to take mail for an address, from a message about this big.
    Recipient { address: String, size: Option<u64> },
    /// TXT records, for SPF, DKIM, and DMARC.
    Texts { name: String },
    /// MX records, as `10 mail.example.com`.
    MailServers { name: String },
    /// IPv4 addresses.
    V4 { name: String },
    /// IPv6 addresses.
    V6 { name: String },
    /// Whether a mail app's username and mail app password are right.
    SignIn { username: String, password: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub(crate) enum Answer {
    /// What to say to the other mail server: a code, such as 250, and
    /// what follows it.
    Reply {
        code: u16,
        text: String,
    },
    Found {
        records: Vec<String>,
    },
    /// There's no such name.
    NoName,
    /// The name has no records of that kind.
    NoRecord,
    /// The lookup didn't work, so it may later.
    Failed,
}

impl Answer {
    pub(crate) fn reply(code: u16, text: impl Into<String>) -> Self {
        Self::Reply {
            code,
            text: text.into(),
        }
    }
}

/// Who a message is from and for, and what the checks found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Envelope {
    /// What the other server said its name was.
    pub helo: String,
    /// The address it gave for problems, empty for a bounce.
    pub mail_from: String,
    /// The addresses the server said yes to.
    pub recipients: Vec<String>,
    /// The TLS version, when encrypted.
    pub encrypted: Option<String>,
    pub checks: Checks,
    /// The message's words, as numbers, for the spam filter.
    #[serde(default)]
    pub words: Vec<u32>,
}

/// What checking where a message comes from found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Checks {
    /// The domain of the address in the message's From.
    pub from_domain: Option<String>,
    /// That address, in lowercase.
    #[serde(default)]
    pub sender: Option<String>,
    pub verdict: Verdict,
    /// The `Authentication-Results` header's value.
    pub results: String,
}

/// What the checks come to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verdict {
    /// The message is from the domain it says.
    Pass,
    /// The domain says nothing either way.
    #[default]
    Unknown,
    /// The domain says its mail comes from elsewhere.
    Fail,
}

impl Verdict {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Unknown => "unknown",
            Self::Fail => "fail",
        }
    }
}

const HELLO: u8 = 1;
const DATA: u8 = 2;
const CLOSED: u8 = 3;
const ENCRYPTED: u8 = 4;
const ANSWER: u8 = 5;
const SEND: u8 = 10;
const ENCRYPT: u8 = 11;
const ASK: u8 = 12;
const DELIVER: u8 = 13;

pub(crate) fn json<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("frames serialize")
}

pub(crate) fn parse<T: for<'a> Deserialize<'a>>(bytes: &[u8]) -> io::Result<T> {
    serde_json::from_slice(bytes).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

pub(crate) fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

pub(crate) fn frame(kind: u8, contents: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(contents.len() + 5);
    bytes.push(kind);
    bytes.extend_from_slice(
        &u32::try_from(contents.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    bytes.extend_from_slice(contents);
    bytes
}

/// A frame's kind and length, from its first five bytes.
pub(crate) fn head(bytes: [u8; 5]) -> io::Result<(u8, usize)> {
    let length = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if length > MAX_FRAME {
        return Err(bad("a frame is too large"));
    }
    Ok((bytes[0], length))
}

impl ToReceiver {
    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Self::Hello(hello) => frame(HELLO, &json(hello)),
            Self::Data(bytes) => frame(DATA, bytes),
            Self::Closed => frame(CLOSED, &[]),
            Self::Encrypted(version) => frame(ENCRYPTED, &json(version)),
            Self::Answer(answer) => frame(ANSWER, &json(answer)),
        }
    }

    pub(crate) fn decode(kind: u8, contents: Vec<u8>) -> io::Result<Self> {
        Ok(match kind {
            HELLO => Self::Hello(parse(&contents)?),
            DATA => Self::Data(contents),
            CLOSED => Self::Closed,
            ENCRYPTED => Self::Encrypted(parse(&contents)?),
            ANSWER => Self::Answer(parse(&contents)?),
            _ => return Err(bad("an unknown frame")),
        })
    }

    /// Reads one frame, or `None` at the end.
    pub(crate) fn read(from: &mut impl Read) -> io::Result<Option<Self>> {
        let mut first = [0; 5];
        match from.read_exact(&mut first) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(err),
        }
        let (kind, length) = head(first)?;
        let mut contents = vec![0; length];
        from.read_exact(&mut contents)?;
        Self::decode(kind, contents).map(Some)
    }
}

impl FromReceiver {
    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Self::Send(bytes) => frame(SEND, bytes),
            Self::Encrypt(reply) => frame(ENCRYPT, reply),
            Self::Ask(ask) => frame(ASK, &json(ask)),
            Self::Deliver(envelope, message) => {
                let envelope = json(envelope);
                let mut contents = Vec::with_capacity(envelope.len() + message.len() + 4);
                contents.extend_from_slice(
                    &u32::try_from(envelope.len())
                        .unwrap_or(u32::MAX)
                        .to_be_bytes(),
                );
                contents.extend_from_slice(&envelope);
                contents.extend_from_slice(message);
                frame(DELIVER, &contents)
            }
        }
    }

    pub(crate) fn decode(kind: u8, mut contents: Vec<u8>) -> io::Result<Self> {
        Ok(match kind {
            SEND => Self::Send(contents),
            ENCRYPT => Self::Encrypt(contents),
            ASK => Self::Ask(parse(&contents)?),
            DELIVER => {
                let length = contents
                    .first_chunk::<4>()
                    .map(|bytes| u32::from_be_bytes(*bytes) as usize)
                    .filter(|length| length + 4 <= contents.len())
                    .ok_or_else(|| bad("a message without its envelope"))?;
                let envelope = parse(&contents[4..4 + length])?;
                contents.drain(..4 + length);
                Self::Deliver(envelope, contents)
            }
            _ => return Err(bad("an unknown frame")),
        })
    }

    pub(crate) fn write(&self, to: &mut impl Write) -> io::Result<()> {
        to.write_all(&self.encode())?;
        to.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_read_back_as_they_were() {
        let hello = ToReceiver::Hello(Hello {
            client: "203.0.113.5".parse().unwrap(),
            names: vec!["mx.example.org".into()],
            host: "mail.home.example.com".into(),
            encrypt: true,
            size: 1000,
            submission: true,
            encrypted: Some("TLSv1.3".into()),
            plain_sign_in: false,
        });
        let answer = ToReceiver::Answer(Answer::Found {
            records: vec!["v=spf1 -all".into()],
        });
        let mut bytes = Vec::new();
        for frame in [&hello, &ToReceiver::Data(b"EHLO x\r\n".to_vec()), &answer] {
            bytes.extend(frame.encode());
        }
        let mut reading = &bytes[..];
        assert_eq!(ToReceiver::read(&mut reading).unwrap(), Some(hello));
        assert_eq!(
            ToReceiver::read(&mut reading).unwrap(),
            Some(ToReceiver::Data(b"EHLO x\r\n".to_vec()))
        );
        assert_eq!(ToReceiver::read(&mut reading).unwrap(), Some(answer));
        assert_eq!(ToReceiver::read(&mut reading).unwrap(), None);

        let deliver = FromReceiver::Deliver(
            Envelope {
                mail_from: "lee@example.org".into(),
                recipients: vec!["sam@example.com".into()],
                ..Envelope::default()
            },
            b"Subject: Hi\r\n\r\nHello.\r\n".to_vec(),
        );
        let encrypt = FromReceiver::Encrypt(b"220 2.0.0 Ready\r\n".to_vec());
        for frame in [deliver, encrypt] {
            let encoded = frame.encode();
            let (kind, length) = head(encoded[..5].try_into().unwrap()).unwrap();
            assert_eq!(length, encoded.len() - 5);
            assert_eq!(
                FromReceiver::decode(kind, encoded[5..].to_vec()).unwrap(),
                frame
            );
        }
    }

    #[test]
    fn refuses_frames_it_cant_trust() {
        assert!(head([DATA, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(FromReceiver::decode(DELIVER, vec![0, 0, 0, 200, b'{']).is_err());
        assert!(FromReceiver::decode(99, Vec::new()).is_err());
    }
}
