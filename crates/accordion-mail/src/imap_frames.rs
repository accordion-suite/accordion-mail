//! What the server and `mail-imap` in the sandbox say to each other
//! ([`crate::apps`] and [`crate::imap_in`]), as [`crate::frames`] does for
//! mail from other servers.
//!
//! `mail-imap` speaks IMAP with the mail app, and asks the server for
//! everything: whether a password is right, the person's folders, what's
//! in them, a message's bytes, and changes to flags. It knows a person's
//! messages only by their UIDs in the folder it has open, so it can't ask
//! for anyone else's.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::frames::{bad, frame, head, json, parse};

/// About the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Hello {
    /// Whether signing in is allowed: once encrypted, or from this
    /// computer on a developer's own port.
    pub sign_in: bool,
    /// This server's name, for the greeting.
    pub host: String,
}

/// What the server tells `mail-imap`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ToImap {
    /// First, about the connection.
    Hello(Hello),
    /// What the mail app sent.
    Data(Vec<u8>),
    /// The mail app hung up.
    Closed,
    /// The answer to the last question, with a message's bytes for
    /// [`Ask::Contents`].
    Answer(Reply, Vec<u8>),
    /// Something in the person's mail changed.
    Changed,
}

/// What `mail-imap` tells the server.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FromImap {
    /// Something to write to the mail app.
    Send(Vec<u8>),
    Ask(Ask),
    /// A question with a message's bytes, for [`Ask::Append`].
    AskWith(Ask, Vec<u8>),
}

/// A message's flags, as bits.
pub(crate) const SEEN: u8 = 1;
pub(crate) const FLAGGED: u8 = 2;
pub(crate) const ANSWERED: u8 = 4;
pub(crate) const DRAFT: u8 = 8;
pub(crate) const FORWARDED: u8 = 16;
pub(crate) const ALL_FLAGS: u8 = SEEN | FLAGGED | ANSWERED | DRAFT | FORWARDED;
/// Marked to leave the folder at the next EXPUNGE. Unlike the others, it's
/// the message's in one folder only.
pub(crate) const DELETED: u8 = 32;

/// A message in a folder: its UID, its flags, and its modseq.
pub(crate) type Entry = (u32, u8, u64);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub(crate) enum Ask {
    /// Whether a mail app password is right. `username` may be an address.
    SignIn {
        username: String,
        password: String,
    },
    /// The person's folders.
    Folders,
    /// How many messages a folder has, and how many are unseen.
    Status {
        folder: Uuid,
    },
    /// Everything in a folder, for opening it.
    Open {
        folder: Uuid,
    },
    /// What changed in a folder after `modseq`, and messages from
    /// `uid_next` on.
    Since {
        folder: Uuid,
        modseq: u64,
        uid_next: u32,
    },
    /// The size of each message, and when it arrived.
    Facts {
        folder: Uuid,
        uids: Vec<u32>,
    },
    /// A message's bytes, or only its header.
    Contents {
        folder: Uuid,
        uid: u32,
        header_only: bool,
    },
    /// Turns flags on and off. With `unchanged_since`, leaves alone the
    /// messages changed after it.
    Flags {
        folder: Uuid,
        uids: Vec<u32>,
        add: u8,
        remove: u8,
        unchanged_since: Option<u64>,
    },
    /// The messages whose `field` has the words in `text`, by Mail's
    /// index.
    Search {
        folder: Uuid,
        field: Field,
        text: String,
    },
    /// Copies messages to another folder, or with `copy` false, moves
    /// them there.
    Move {
        from: Uuid,
        uids: Vec<u32>,
        to: Uuid,
        copy: bool,
    },
    /// Takes the messages marked deleted out of a folder, or only those of
    /// `uids` that are marked.
    Expunge {
        folder: Uuid,
        uids: Option<Vec<u32>>,
    },
    /// Keeps a message, whose bytes come with the question, in a folder.
    /// `message_id` is the one the message gives, for one saved to Sent.
    Append {
        folder: Uuid,
        flags: u8,
        /// When it arrived, in seconds since 1970, if the app says.
        date: Option<i64>,
        message_id: Option<String>,
    },
    /// Makes a label, by its name as the person sees it.
    Create {
        name: String,
    },
    Rename {
        folder: Uuid,
        name: String,
    },
    Delete {
        folder: Uuid,
    },
}

/// Where a search looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Field {
    From,
    /// To, Cc, and Bcc.
    Recipients,
    Subject,
    Body,
    /// All of it.
    Text,
}

/// One of the person's folders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Folder {
    pub id: Uuid,
    /// Its name, with slashes between the labels it's nested in, as the
    /// person sees it. `INBOX` for their Inbox.
    pub name: String,
    /// What it's for, such as `sent`, for one of Mail's own.
    pub role: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Opened {
    pub uid_validity: u32,
    pub uid_next: u32,
    /// The highest modseq of anything in it, or higher.
    pub modseq: u64,
    /// In order of UID.
    pub messages: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Changes {
    pub uid_next: u32,
    pub modseq: u64,
    /// Messages changed or added, in order of UID.
    pub changed: Vec<Entry>,
    /// UIDs that left the folder.
    pub vanished: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub(crate) enum Reply {
    SignedIn {
        username: String,
    },
    /// What went wrong, for the mail app to show.
    No {
        text: String,
    },
    Folders {
        folders: Vec<Folder>,
    },
    Status {
        messages: u32,
        unseen: u32,
        /// Marked deleted.
        #[serde(default)]
        deleted: u32,
        uid_next: u32,
        uid_validity: u32,
        modseq: u64,
    },
    Opened(Opened),
    Changes(Changes),
    /// Size and arrival, as the database writes times, by UID. A message
    /// that's gone is left out.
    Facts {
        facts: Vec<(u32, u64, String)>,
    },
    /// The bytes follow the answer.
    Contents {
        size: u64,
        received_at: String,
    },
    /// The message isn't in the folder any more.
    Gone,
    Flagged {
        /// The messages whose flags or modseq changed.
        changed: Vec<Entry>,
        /// The ones left alone, since they changed after
        /// `unchanged_since`.
        modified: Vec<u32>,
    },
    Uids {
        uids: Vec<u32>,
    },
    /// After [`Ask::Move`]: the UID validity of the folder they went to,
    /// each message's UID there by its UID where it was, and the UIDs that
    /// left where they were.
    Moved {
        uid_validity: u32,
        copied: Vec<(u32, u32)>,
        gone: Vec<u32>,
    },
    /// The UIDs that left the folder.
    Expunged {
        gone: Vec<u32>,
    },
    /// Where a message was kept, or the copy Mail already had.
    Appended {
        uid_validity: u32,
        uid: u32,
    },
    Done,
}

const HELLO: u8 = 1;
const DATA: u8 = 2;
const CLOSED: u8 = 3;
const ANSWER: u8 = 4;
const CHANGED: u8 = 5;
const SEND: u8 = 10;
const ASK: u8 = 11;
const ASK_WITH: u8 = 12;

impl ToImap {
    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Self::Hello(hello) => frame(HELLO, &json(hello)),
            Self::Data(bytes) => frame(DATA, bytes),
            Self::Closed => frame(CLOSED, &[]),
            Self::Answer(reply, bytes) => frame(ANSWER, &with_bytes(&json(reply), bytes)),
            Self::Changed => frame(CHANGED, &[]),
        }
    }

    pub(crate) fn decode(kind: u8, mut contents: Vec<u8>) -> io::Result<Self> {
        Ok(match kind {
            HELLO => Self::Hello(parse(&contents)?),
            DATA => Self::Data(contents),
            CLOSED => Self::Closed,
            ANSWER => {
                let reply = split_bytes(&mut contents)?;
                Self::Answer(parse(&reply)?, contents)
            }
            CHANGED => Self::Changed,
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

impl FromImap {
    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Self::Send(bytes) => frame(SEND, bytes),
            Self::Ask(ask) => frame(ASK, &json(ask)),
            Self::AskWith(ask, bytes) => frame(ASK_WITH, &with_bytes(&json(ask), bytes)),
        }
    }

    pub(crate) fn decode(kind: u8, mut contents: Vec<u8>) -> io::Result<Self> {
        Ok(match kind {
            SEND => Self::Send(contents),
            ASK => Self::Ask(parse(&contents)?),
            ASK_WITH => {
                let ask = split_bytes(&mut contents)?;
                Self::AskWith(parse(&ask)?, contents)
            }
            _ => return Err(bad("an unknown frame")),
        })
    }

    pub(crate) fn write(&self, to: &mut impl Write) -> io::Result<()> {
        to.write_all(&self.encode())?;
        to.flush()
    }
}

/// JSON, then bytes, with the JSON's length first.
fn with_bytes(json: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut contents = Vec::with_capacity(json.len() + bytes.len() + 4);
    contents.extend_from_slice(&u32::try_from(json.len()).unwrap_or(u32::MAX).to_be_bytes());
    contents.extend_from_slice(json);
    contents.extend_from_slice(bytes);
    contents
}

/// Takes the JSON off the front of what [`with_bytes`] wrote, leaving the
/// bytes.
fn split_bytes(contents: &mut Vec<u8>) -> io::Result<Vec<u8>> {
    let length = contents
        .first_chunk::<4>()
        .map(|bytes| u32::from_be_bytes(*bytes) as usize)
        .filter(|length| length + 4 <= contents.len())
        .ok_or_else(|| bad("a frame without its JSON"))?;
    let json = contents[4..4 + length].to_vec();
    contents.drain(..4 + length);
    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_read_back_as_they_were() {
        let frames = [
            ToImap::Hello(Hello {
                sign_in: true,
                host: "home.example.com".into(),
            }),
            ToImap::Data(b"a1 NOOP\r\n".to_vec()),
            ToImap::Answer(
                Reply::Contents {
                    size: 5,
                    received_at: "2026-12-25T08:00:00.000Z".into(),
                },
                b"Hi.\r\n".to_vec(),
            ),
            ToImap::Changed,
            ToImap::Closed,
        ];
        let mut bytes = Vec::new();
        for frame in &frames {
            bytes.extend(frame.encode());
        }
        let mut reading = &bytes[..];
        for frame in frames {
            assert_eq!(ToImap::read(&mut reading).unwrap(), Some(frame));
        }
        assert_eq!(ToImap::read(&mut reading).unwrap(), None);

        let ask = FromImap::Ask(Ask::Flags {
            folder: Uuid::nil(),
            uids: vec![1, 2],
            add: SEEN,
            remove: 0,
            unchanged_since: Some(7),
        });
        let encoded = ask.encode();
        let (kind, length) = head(encoded[..5].try_into().unwrap()).unwrap();
        assert_eq!(length, encoded.len() - 5);
        assert_eq!(FromImap::decode(kind, encoded[5..].to_vec()).unwrap(), ask);

        let append = FromImap::AskWith(
            Ask::Append {
                folder: Uuid::nil(),
                flags: SEEN | DRAFT,
                date: Some(1_800_000_000),
                message_id: Some("a@b".into()),
            },
            b"Subject: Hi\r\n\r\nHello.\r\n".to_vec(),
        );
        let encoded = append.encode();
        let (kind, _) = head(encoded[..5].try_into().unwrap()).unwrap();
        assert_eq!(
            FromImap::decode(kind, encoded[5..].to_vec()).unwrap(),
            append
        );
    }

    #[test]
    fn refuses_frames_it_cant_trust() {
        assert!(ToImap::decode(ANSWER, vec![0, 0, 0, 200, b'{']).is_err());
        assert!(FromImap::decode(99, Vec::new()).is_err());
        assert!(FromImap::decode(ASK, b"{\"ask\":\"everyone\"}".to_vec()).is_err());
        assert!(FromImap::decode(ASK_WITH, vec![0, 0, 1, 0, b'{']).is_err());
    }
}
