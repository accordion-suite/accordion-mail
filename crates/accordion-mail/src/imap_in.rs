//! IMAP for mail apps (decision 44). It runs in the sandbox as `mail-imap`,
//! one for each connection, since it reads whatever a mail app, or anyone
//! who can reach the port, sends. It reaches nothing but the server,
//! through the socket on its standard input ([`crate::imap_frames`]).
//!
//! `imap-codec` reads each command. This keeps the open folder's UIDs and
//! flags, turns sequence numbers into UIDs, reads messages to answer for
//! their structure and parts, and asks the server for the rest, including
//! every change.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::num::NonZeroU32;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

use imap_codec::decode::{
    AuthenticateDataDecodeError, CommandDecodeError, Decoder, IdleDoneDecodeError,
};
use imap_codec::fragmentizer::{FragmentInfo, Fragmentizer, LiteralAnnouncement};
use imap_codec::imap_types::auth::{AuthMechanism, AuthenticateData};
use imap_codec::imap_types::command::{
    Command, CommandBody, FetchModifier, SelectParameter, StoreModifier,
};
use imap_codec::imap_types::core::LiteralMode;
use imap_codec::imap_types::datetime::DateTime;
use imap_codec::imap_types::extensions::binary::LiteralOrLiteral8;
use imap_codec::imap_types::fetch::{
    Macro, MacroOrMessageDataItemNames, MessageDataItemName, Section,
};
use imap_codec::imap_types::flag::{Flag, StoreResponse, StoreType};
use imap_codec::imap_types::mailbox::{ListMailbox, Mailbox};
use imap_codec::imap_types::search::SearchKey;
use imap_codec::imap_types::sequence::{SeqOrUid, Sequence, SequenceSet};
use imap_codec::imap_types::status::StatusDataItemName;
use imap_codec::{AuthenticateDataCodec, CommandCodec, IdleDoneCodec};
use mail_parser::MessageParser;

use crate::imap::decode_utf7;
use crate::imap_frames::{
    ANSWERED, Ask, Changes, DELETED, DRAFT, Entry, FLAGGED, FORWARDED, Field, Folder, FromImap,
    Hello, Opened, Reply, SEEN, ToImap,
};
use crate::imap_out::{
    Wanted, body_structure, encode_utf7, envelope, flags, header_end, header_fields, internal_date,
    literal, matches_pattern, section as section_bytes, string,
};

pub const COMMAND: &str = "mail-imap";

/// The longest command, with its literals: a message to save, which can
/// be as large as Mail keeps, and a little room for the rest.
const MAX_COMMAND: u32 = (crate::message::MAX_MESSAGE + 64 * 1024) as u32;

/// How much a mail app can send ahead while a command is answered.
const MAX_WAITING: usize = 16 * 1024 * 1024;

/// Bad commands in a row before hanging up.
const MAX_MISTAKES: u32 = 20;

/// What's written back is sent on once it's this big.
const SEND_AT: usize = 64 * 1024;

/// How many UIDs one question about sizes and dates names.
const FACTS_AT_ONCE: usize = 2000;

/// The messages whose headers a search reads, at most. More is refused,
/// since each is read from disk.
const MAX_HEADER_SEARCH: usize = 20_000;

/// Serves one mail app on its standard input, until it or the server
/// hangs up. Returns the exit code.
pub fn main() -> i32 {
    let stream = match io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(UnixStream::from)
    {
        Ok(stream) => stream,
        Err(err) => {
            eprintln!("{COMMAND}: no connection: {err}");
            return 2;
        }
    };
    match Session::new(stream).and_then(|mut session| session.run()) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("{COMMAND}: {err}");
            1
        }
    }
}

/// The socket to the server, and what the mail app sent that hasn't been
/// read yet.
struct Channel {
    stream: UnixStream,
    fragmentizer: Fragmentizer,
    /// Bytes from the mail app the fragmentizer hasn't been given yet,
    /// since it should only be given more when it needs them.
    waiting: VecDeque<Vec<u8>>,
    waiting_bytes: usize,
    /// Whether the mail app hung up.
    closed: bool,
    /// Whether the server said something changed since the last look.
    changed: bool,
    out: Vec<u8>,
}

/// One whole message from the mail app: a command, or a line it sends
/// partway through one.
enum Incoming {
    Message(Vec<u8>),
    /// Too long, or a literal refused: the tag, if any, to answer.
    TooLong(Option<String>),
}

impl Channel {
    fn frame(&mut self) -> io::Result<ToImap> {
        Ok(ToImap::read(&mut self.stream)?.unwrap_or(ToImap::Closed))
    }

    /// Takes one frame from the server. Returns false once the mail app
    /// has hung up.
    fn fill(&mut self) -> io::Result<bool> {
        if self.closed {
            return Ok(false);
        }
        match self.frame()? {
            ToImap::Data(bytes) => self.keep(bytes)?,
            ToImap::Closed => self.closed = true,
            ToImap::Changed => self.changed = true,
            other => return Err(io::Error::other(format!("unexpected {other:?}"))),
        }
        Ok(!self.closed || !self.waiting.is_empty())
    }

    fn keep(&mut self, bytes: Vec<u8>) -> io::Result<()> {
        self.waiting_bytes += bytes.len();
        if self.waiting_bytes > MAX_WAITING {
            return Err(io::Error::other("the mail app sent too much at once"));
        }
        self.waiting.push_back(bytes);
        Ok(())
    }

    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.out.extend_from_slice(bytes);
        if self.out.len() >= SEND_AT {
            self.flush()?;
        }
        Ok(())
    }

    fn line(&mut self, text: &str) -> io::Result<()> {
        self.send(text.as_bytes())?;
        self.send(b"\r\n")
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        FromImap::Send(std::mem::take(&mut self.out)).write(&mut self.stream)
    }

    /// Asks the server, keeping whatever the mail app sends meanwhile.
    fn ask(&mut self, ask: Ask) -> io::Result<(Reply, Vec<u8>)> {
        self.question(FromImap::Ask(ask))
    }

    /// Asks the server, with bytes for it.
    fn ask_with(&mut self, ask: Ask, bytes: Vec<u8>) -> io::Result<(Reply, Vec<u8>)> {
        self.question(FromImap::AskWith(ask, bytes))
    }

    fn question(&mut self, question: FromImap) -> io::Result<(Reply, Vec<u8>)> {
        self.flush()?;
        question.write(&mut self.stream)?;
        loop {
            match self.frame()? {
                ToImap::Answer(reply, bytes) => return Ok((reply, bytes)),
                ToImap::Data(bytes) => self.keep(bytes)?,
                ToImap::Closed => self.closed = true,
                ToImap::Changed => self.changed = true,
                other => return Err(io::Error::other(format!("unexpected {other:?}"))),
            }
        }
    }

    /// The next whole message from the mail app, or `None` once it has
    /// hung up. A synchronizing literal is agreed to with a continuation,
    /// unless it's too long.
    fn next(&mut self) -> io::Result<Option<Incoming>> {
        loop {
            match self.fragmentizer.progress() {
                Some(FragmentInfo::Line {
                    announcement: Some(LiteralAnnouncement { mode, length }),
                    ..
                }) => {
                    let room =
                        MAX_COMMAND.saturating_sub(self.fragmentizer.message_bytes().len() as u32);
                    if length > room {
                        let tag = self
                            .fragmentizer
                            .decode_tag()
                            .map(|tag| tag.as_ref().to_owned());
                        if mode == LiteralMode::Sync {
                            // The app waits for a yes, so it sends nothing
                            // more of this command.
                            self.fragmentizer.skip_message();
                            return Ok(Some(Incoming::TooLong(tag)));
                        }
                        self.fragmentizer.poison_message();
                    } else if mode == LiteralMode::Sync {
                        self.send(b"+ Ready\r\n")?;
                        self.flush()?;
                    }
                }
                Some(_) => {}
                None => {
                    if let Some(bytes) = self.waiting.pop_front() {
                        self.waiting_bytes -= bytes.len();
                        self.fragmentizer.enqueue_bytes(&bytes);
                        continue;
                    }
                    self.flush()?;
                    if !self.fill()? {
                        return Ok(None);
                    }
                    continue;
                }
            }
            if self.fragmentizer.is_message_complete() {
                if self.fragmentizer.is_max_message_size_exceeded()
                    || self.fragmentizer.is_message_poisoned()
                {
                    let tag = self
                        .fragmentizer
                        .decode_tag()
                        .map(|tag| tag.as_ref().to_owned());
                    return Ok(Some(Incoming::TooLong(tag)));
                }
                return Ok(Some(Incoming::Message(
                    self.fragmentizer.message_bytes().to_vec(),
                )));
            }
        }
    }
}

/// The folder that's open.
struct Selected {
    folder: Folder,
    read_only: bool,
    uid_next: u32,
    /// The highest modseq looked at.
    modseq: u64,
    /// In order of UID, so a message's sequence number is its place plus 1.
    messages: Vec<Entry>,
    /// UIDs that left, to be told once telling is allowed.
    vanished: Vec<u32>,
    /// Sizes and arrival times already asked for.
    facts: HashMap<u32, (u64, String)>,
}

impl Selected {
    fn place(&self, uid: u32) -> Option<usize> {
        self.messages
            .binary_search_by_key(&uid, |entry| entry.0)
            .ok()
    }

    fn last_uid(&self) -> u32 {
        self.messages.last().map_or(0, |entry| entry.0)
    }
}

/// Which sequence numbers a command may renumber with: an EXPUNGE
/// mustn't come during FETCH, STORE, or SEARCH by sequence number.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Telling {
    All,
    NoExpunges,
}

struct Session {
    channel: Channel,
    hello: Hello,
    signed_in: bool,
    folders: Vec<Folder>,
    selected: Option<Selected>,
    condstore: bool,
    qresync: bool,
    mistakes: u32,
}

/// Why a command can't go on, as IMAP's tagged NO or BAD.
enum Refusal {
    No(String),
    Bad(String),
}

type Done = Result<String, Refusal>;

fn no<T>(text: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::No(text.into()))
}

fn bad<T>(text: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::Bad(text.into()))
}

/// What a command does for the server and the open folder, apart from
/// what it writes.
struct Outcome {
    done: Done,
    telling: Telling,
}

impl Session {
    fn new(stream: UnixStream) -> io::Result<Self> {
        let mut channel = Channel {
            stream,
            fragmentizer: Fragmentizer::new(MAX_COMMAND),
            waiting: VecDeque::new(),
            waiting_bytes: 0,
            closed: false,
            changed: false,
            out: Vec::new(),
        };
        let hello = match channel.frame()? {
            ToImap::Hello(hello) => hello,
            other => return Err(io::Error::other(format!("expected hello, got {other:?}"))),
        };
        Ok(Self {
            channel,
            hello,
            signed_in: false,
            folders: Vec::new(),
            selected: None,
            condstore: false,
            qresync: false,
            mistakes: 0,
        })
    }

    fn capabilities(&self) -> String {
        let mut words = vec![
            "IMAP4rev1",
            "LITERAL+",
            "ID",
            "ENABLE",
            "IDLE",
            "NAMESPACE",
            "UNSELECT",
            "CHILDREN",
        ];
        if self.signed_in {
            words.extend(["SPECIAL-USE", "CONDSTORE", "QRESYNC", "MOVE", "UIDPLUS"]);
        } else if self.hello.sign_in {
            words.extend(["SASL-IR", "AUTH=PLAIN"]);
        } else {
            words.push("LOGINDISABLED");
        }
        words.join(" ")
    }

    fn run(&mut self) -> io::Result<()> {
        let greeting = format!(
            "* OK [CAPABILITY {}] Accordion Mail is ready",
            self.capabilities()
        );
        self.channel.line(&greeting)?;
        while let Some(incoming) = self.channel.next()? {
            let bytes = match incoming {
                Incoming::Message(bytes) => bytes,
                Incoming::TooLong(tag) => {
                    let tag = tag.unwrap_or_else(|| "*".into());
                    self.channel
                        .line(&format!("{tag} NO [TOOBIG] That command is too long"))?;
                    continue;
                }
            };
            let command = match CommandCodec::default().decode(&bytes) {
                Ok((&[], command)) => command,
                Ok(_)
                | Err(CommandDecodeError::Incomplete | CommandDecodeError::LiteralFound { .. }) => {
                    self.mistake(&bytes, "That command has more than one line")?;
                    continue;
                }
                Err(CommandDecodeError::Failed) => {
                    self.mistake(&bytes, "Accordion couldn't read that command")?;
                    continue;
                }
            };
            self.mistakes = 0;
            let tag = command.tag.as_ref().to_owned();
            if matches!(command.body, CommandBody::Logout) {
                self.channel.line("* BYE Signing out")?;
                self.channel.line(&format!("{tag} OK Signed out"))?;
                self.channel.flush()?;
                return Ok(());
            }
            let Some(outcome) = self.command(&tag, command, &bytes)? else {
                return Ok(());
            };
            let wanted = self.channel.changed;
            if wanted && self.signed_in {
                self.refresh(outcome.telling)?;
            } else if outcome.telling == Telling::All {
                self.tell_vanished()?;
            }
            match outcome.done {
                Ok(text) => self.channel.line(&format!("{tag} OK {text}"))?,
                Err(Refusal::No(text)) => self.channel.line(&format!("{tag} NO {text}"))?,
                Err(Refusal::Bad(text)) => self.channel.line(&format!("{tag} BAD {text}"))?,
            }
        }
        self.channel.flush()
    }

    fn mistake(&mut self, bytes: &[u8], text: &str) -> io::Result<()> {
        self.mistakes += 1;
        let tag = bytes
            .iter()
            .position(|&b| b == b' ')
            .and_then(|end| std::str::from_utf8(&bytes[..end]).ok())
            .filter(|tag| {
                !tag.is_empty()
                    && tag
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b"+(){%*\\\"".contains(&b))
            });
        self.channel
            .line(&format!("{} BAD {text}", tag.unwrap_or("*")))?;
        if self.mistakes >= MAX_MISTAKES {
            self.channel
                .line("* BYE Too many commands Accordion couldn't read")?;
            self.channel.flush()?;
            return Err(io::Error::other("too many bad commands"));
        }
        Ok(())
    }

    /// Answers one command. `None` means hang up.
    fn command(
        &mut self,
        tag: &str,
        command: Command<'_>,
        raw: &[u8],
    ) -> io::Result<Option<Outcome>> {
        let all = |done| {
            Some(Outcome {
                done,
                telling: Telling::All,
            })
        };
        let body = command.body;
        if !self.signed_in {
            let done = match body {
                CommandBody::Capability => self.capability(),
                CommandBody::Noop => Ok("Nothing to do".into()),
                CommandBody::Id { .. } => self.id(),
                CommandBody::Login { username, password } => {
                    let username = String::from_utf8_lossy(username.as_ref()).into_owned();
                    let password =
                        String::from_utf8_lossy(password.declassify().as_ref()).into_owned();
                    self.sign_in(username, password)?
                }
                CommandBody::Authenticate {
                    mechanism,
                    initial_response,
                } => {
                    let first = initial_response.map(|response| response.declassify().to_vec());
                    match self.authenticate(tag, mechanism, first)? {
                        Some(done) => done,
                        None => return Ok(None),
                    }
                }
                CommandBody::StartTLS => bad("This connection is already encrypted"),
                _ => bad("Sign in first"),
            };
            return Ok(all(done));
        }
        let outcome = match body {
            CommandBody::Capability => all(self.capability()),
            CommandBody::Noop | CommandBody::Check => {
                self.channel.changed = true;
                all(Ok("Done".into()))
            }
            CommandBody::Id { .. } => all(self.id()),
            CommandBody::Login { .. } | CommandBody::Authenticate { .. } => {
                all(bad("You're signed in already"))
            }
            CommandBody::StartTLS => all(bad("This connection is already encrypted")),
            CommandBody::Enable { .. } => all(self.enable(raw)),
            CommandBody::Namespace => {
                self.channel.line("* NAMESPACE ((\"\" \"/\")) NIL NIL")?;
                all(Ok("Done".into()))
            }
            CommandBody::List {
                reference,
                mailbox_wildcard,
            } => all(self.list(&reference, &mailbox_wildcard, false)?),
            CommandBody::Lsub {
                reference,
                mailbox_wildcard,
            } => all(self.list(&reference, &mailbox_wildcard, true)?),
            CommandBody::Subscribe { mailbox } | CommandBody::Unsubscribe { mailbox } => all(self
                .find_folder(&mailbox)?
                .map(|_| "Every folder is always listed".to_owned())),
            CommandBody::Status {
                mailbox,
                item_names,
            } => all(self.status(&mailbox, &item_names)?),
            CommandBody::Select {
                mailbox,
                parameters,
            } => all(self.select(&mailbox, false, &parameters)?),
            CommandBody::Examine {
                mailbox,
                parameters,
            } => all(self.select(&mailbox, true, &parameters)?),
            CommandBody::Idle => match self.idle(tag)? {
                Some(done) => all(done),
                None => return Ok(None),
            },
            CommandBody::Create { mailbox } => all(self.create(&mailbox)?),
            CommandBody::Delete { mailbox } => all(self.delete(&mailbox)?),
            CommandBody::Rename { from, to } => all(self.rename(&from, &to)?),
            CommandBody::Append {
                mailbox,
                flags,
                date,
                message,
            } => {
                let bytes = match &message {
                    LiteralOrLiteral8::Literal(literal) => literal.data(),
                    LiteralOrLiteral8::Literal8(literal) => literal.data.as_ref(),
                };
                all(self.append(&mailbox, &flags, date.as_ref(), bytes)?)
            }
            CommandBody::Close => {
                // What's marked deleted goes, without a word.
                let writable = self
                    .selected
                    .as_ref()
                    .is_some_and(|selected| !selected.read_only);
                if writable {
                    let _ = self.expunge(None, true)?;
                }
                let done = match self.selected.take() {
                    Some(_) => Ok("Closed".into()),
                    None => bad("No folder is open"),
                };
                all(done)
            }
            CommandBody::Unselect => {
                let done = match self.selected.take() {
                    Some(_) => Ok("Closed".into()),
                    None => bad("No folder is open"),
                };
                all(done)
            }
            CommandBody::Fetch {
                sequence_set,
                macro_or_item_names,
                uid,
                modifiers,
            } => Some(Outcome {
                done: self.fetch(&sequence_set, macro_or_item_names, uid, &modifiers)?,
                telling: if uid {
                    Telling::All
                } else {
                    Telling::NoExpunges
                },
            }),
            CommandBody::Store {
                sequence_set,
                kind,
                response,
                flags,
                uid,
                modifiers,
            } => Some(Outcome {
                done: self.store(&sequence_set, kind, response, &flags, uid, &modifiers)?,
                telling: if uid {
                    Telling::All
                } else {
                    Telling::NoExpunges
                },
            }),
            CommandBody::Search {
                charset,
                criteria,
                uid,
            } => {
                let charset_ok = charset.as_ref().is_none_or(|charset| {
                    let name = charset.as_ref().to_ascii_lowercase();
                    name == "utf-8" || name == "us-ascii"
                });
                let done = match charset_ok {
                    true => self.search(criteria.as_ref(), uid)?,
                    false => no("[BADCHARSET (UTF-8 US-ASCII)] Use UTF-8"),
                };
                Some(Outcome {
                    done,
                    telling: if uid {
                        Telling::All
                    } else {
                        Telling::NoExpunges
                    },
                })
            }
            CommandBody::Expunge => all(self.expunge(None, false)?),
            CommandBody::ExpungeUid { sequence_set } => {
                all(self.expunge(Some(&sequence_set), false)?)
            }
            CommandBody::Copy {
                sequence_set,
                mailbox,
                uid,
            } => all(self.copy(&sequence_set, &mailbox, uid, true)?),
            CommandBody::Move {
                sequence_set,
                mailbox,
                uid,
            } => all(self.copy(&sequence_set, &mailbox, uid, false)?),
            _ => all(bad("Accordion doesn't know that command")),
        };
        Ok(outcome)
    }

    fn capability(&mut self) -> Done {
        let line = format!("* CAPABILITY {}", self.capabilities());
        self.channel.line(&line).map_err(io_refusal)?;
        Ok("Done".into())
    }

    fn id(&mut self) -> Done {
        self.channel
            .line("* ID (\"name\" \"Accordion\")")
            .map_err(io_refusal)?;
        Ok("Done".into())
    }

    fn sign_in(&mut self, username: String, password: String) -> io::Result<Done> {
        if !self.hello.sign_in {
            return Ok(no("[PRIVACYREQUIRED] Connect with encryption to sign in"));
        }
        match self.channel.ask(Ask::SignIn { username, password })?.0 {
            Reply::SignedIn { .. } => {
                self.signed_in = true;
                Ok(Ok(format!(
                    "[CAPABILITY {}] Signed in",
                    self.capabilities()
                )))
            }
            Reply::No { text } => Ok(no(format!("[AUTHENTICATIONFAILED] {text}"))),
            _ => Ok(no("[UNAVAILABLE] Accordion couldn't check that")),
        }
    }

    /// AUTHENTICATE PLAIN: the username and password in one, either with
    /// the command or after a continuation. `None` means hang up.
    fn authenticate(
        &mut self,
        tag: &str,
        mechanism: AuthMechanism<'_>,
        first: Option<Vec<u8>>,
    ) -> io::Result<Option<Done>> {
        if !matches!(mechanism, AuthMechanism::Plain) {
            return Ok(Some(no("Accordion signs in with PLAIN only")));
        }
        if !self.hello.sign_in {
            return Ok(Some(no(
                "[PRIVACYREQUIRED] Connect with encryption to sign in",
            )));
        }
        let response = match first {
            Some(response) => response,
            None => {
                self.channel.send(b"+ \r\n")?;
                let Some(incoming) = self.channel.next()? else {
                    return Ok(None);
                };
                let Incoming::Message(bytes) = incoming else {
                    return Ok(Some(bad("That's too long")));
                };
                match AuthenticateDataCodec::default().decode(&bytes) {
                    Ok((_, AuthenticateData::Continue(data))) => data.declassify().to_vec(),
                    Ok((_, AuthenticateData::Cancel)) => return Ok(Some(bad("Canceled"))),
                    Err(
                        AuthenticateDataDecodeError::Incomplete
                        | AuthenticateDataDecodeError::Failed,
                    ) => {
                        return Ok(Some(bad("Accordion couldn't read that")));
                    }
                }
            }
        };
        let _ = tag;
        let mut parts = response.split(|&b| b == 0);
        let (Some(authorize), Some(username), Some(password), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Ok(Some(bad("That isn't PLAIN")));
        };
        if !authorize.is_empty() && authorize != username {
            return Ok(Some(no(
                "[AUTHORIZATIONFAILED] You can only sign in as yourself",
            )));
        }
        let username = String::from_utf8_lossy(username).into_owned();
        let password = String::from_utf8_lossy(password).into_owned();
        self.sign_in(username, password).map(Some)
    }

    /// ENABLE, from the command as sent, since imap-codec keeps the
    /// names of capabilities it doesn't know to itself.
    fn enable(&mut self, raw: &[u8]) -> Done {
        let text = String::from_utf8_lossy(raw).to_ascii_uppercase();
        let capabilities = text.split_ascii_whitespace().skip(2).map(str::to_owned);
        let mut enabled = Vec::new();
        for name in capabilities {
            match name.as_str() {
                "CONDSTORE" if !self.condstore => {
                    self.condstore = true;
                    enabled.push("CONDSTORE");
                }
                "QRESYNC" if !self.qresync => {
                    self.qresync = true;
                    self.condstore = true;
                    enabled.push("QRESYNC");
                }
                _ => {}
            }
        }
        self.channel
            .line(format!("* ENABLED {}", enabled.join(" ")).trim_end())
            .map_err(io_refusal)?;
        Ok("Enabled".into())
    }

    fn load_folders(&mut self) -> io::Result<Result<(), Refusal>> {
        match self.channel.ask(Ask::Folders)?.0 {
            Reply::Folders { folders } => {
                self.folders = folders;
                Ok(Ok(()))
            }
            Reply::No { text } => Ok(no(text)),
            _ => Ok(no("Accordion couldn't list your folders")),
        }
    }

    /// Each folder's name as mail apps see it. Two that would look the
    /// same get numbers.
    fn imap_names(&self) -> Vec<(String, &Folder)> {
        let mut taken = HashSet::new();
        let mut names = Vec::new();
        for folder in &self.folders {
            let base = encode_utf7(&folder.name);
            let mut name = base.clone();
            let mut number = 2;
            while !taken.insert(name.to_ascii_lowercase()) {
                name = format!("{base} ({number})");
                number += 1;
            }
            names.push((name, folder));
        }
        names
    }

    fn find_folder(&mut self, mailbox: &Mailbox<'_>) -> io::Result<Result<Folder, Refusal>> {
        if let Err(refusal) = self.load_folders()? {
            return Ok(Err(refusal));
        }
        let wanted = match mailbox {
            Mailbox::Inbox => "INBOX".to_owned(),
            Mailbox::Other(other) => String::from_utf8_lossy(other.inner().as_ref()).into_owned(),
        };
        let found = self
            .imap_names()
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(&wanted))
            .map(|(_, folder)| folder.clone());
        Ok(found.map_or_else(|| no("[NONEXISTENT] There's no folder by that name"), Ok))
    }

    fn list(
        &mut self,
        reference: &Mailbox<'_>,
        pattern: &ListMailbox<'_>,
        lsub: bool,
    ) -> io::Result<Done> {
        let reference = match reference {
            Mailbox::Inbox => b"INBOX".to_vec(),
            Mailbox::Other(other) => other.inner().as_ref().to_vec(),
        };
        let pattern: Vec<u8> = match pattern {
            ListMailbox::Token(token) => token.as_ref().to_vec(),
            ListMailbox::String(string) => string.as_ref().to_vec(),
        };
        let verb = if lsub { "LSUB" } else { "LIST" };
        if pattern.is_empty() && !lsub {
            self.channel.line("* LIST (\\Noselect) \"/\" \"\"")?;
            return Ok(Ok(format!("{verb} done")));
        }
        if let Err(refusal) = self.load_folders()? {
            return Ok(Err(refusal));
        }
        let full = [reference, pattern].concat();
        let names = self.imap_names();
        let lower: Vec<String> = names
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        let mut lines = Vec::new();
        for (index, (name, folder)) in names.iter().enumerate() {
            let matched = if name == "INBOX" {
                matches_pattern(&full.to_ascii_uppercase(), b"INBOX")
            } else {
                matches_pattern(&full, name.as_bytes())
            };
            if !matched {
                continue;
            }
            let prefix = format!("{}/", lower[index]);
            let children = lower.iter().any(|other| other.starts_with(&prefix));
            // Labels don't go inside Mail's own folders, so an app that
            // deletes a folder by moving it into Trash deletes it instead.
            let mut attributes = vec![match (children, folder.role.is_some()) {
                (true, _) => "\\HasChildren",
                (false, true) => "\\NoInferiors",
                (false, false) => "\\HasNoChildren",
            }];
            if let Some(special) = folder.role.as_deref().and_then(special_use) {
                attributes.push(special);
            }
            let mut line = format!("* {verb} ({}) \"/\" ", attributes.join(" ")).into_bytes();
            string(&mut line, name.as_bytes());
            line.extend_from_slice(b"\r\n");
            lines.push(line);
        }
        for line in lines {
            self.channel.send(&line)?;
        }
        Ok(Ok(format!("{verb} done")))
    }

    fn status(&mut self, mailbox: &Mailbox<'_>, items: &[StatusDataItemName]) -> io::Result<Done> {
        let folder = match self.find_folder(mailbox)? {
            Ok(folder) => folder,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let (messages, unseen, deleted, uid_next, uid_validity, modseq) =
            match self.channel.ask(Ask::Status { folder: folder.id })?.0 {
                Reply::Status {
                    messages,
                    unseen,
                    deleted,
                    uid_next,
                    uid_validity,
                    modseq,
                } => (messages, unseen, deleted, uid_next, uid_validity, modseq),
                Reply::No { text } => return Ok(no(text)),
                _ => return Ok(no("Accordion couldn't count that folder")),
            };
        let mut parts = Vec::new();
        for item in items {
            match item {
                StatusDataItemName::Messages => parts.push(format!("MESSAGES {messages}")),
                StatusDataItemName::Recent => parts.push("RECENT 0".into()),
                StatusDataItemName::UidNext => parts.push(format!("UIDNEXT {uid_next}")),
                StatusDataItemName::UidValidity => {
                    parts.push(format!("UIDVALIDITY {uid_validity}"))
                }
                StatusDataItemName::Unseen => parts.push(format!("UNSEEN {unseen}")),
                StatusDataItemName::Deleted => parts.push(format!("DELETED {deleted}")),
                StatusDataItemName::HighestModSeq => parts.push(format!("HIGHESTMODSEQ {modseq}")),
                _ => {}
            }
        }
        let mut line = b"* STATUS ".to_vec();
        let name = self
            .imap_names()
            .into_iter()
            .find(|(_, found)| found.id == folder.id)
            .map(|(name, _)| name)
            .unwrap_or_default();
        string(&mut line, name.as_bytes());
        line.extend_from_slice(format!(" ({})\r\n", parts.join(" ")).as_bytes());
        self.channel.send(&line)?;
        Ok(Ok("STATUS done".into()))
    }

    fn select(
        &mut self,
        mailbox: &Mailbox<'_>,
        read_only: bool,
        parameters: &[SelectParameter],
    ) -> io::Result<Done> {
        if self.selected.take().is_some() {
            self.channel
                .line("* OK [CLOSED] Closed the folder that was open")?;
        }
        let folder = match self.find_folder(mailbox)? {
            Ok(folder) => folder,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let opened: Opened = match self.channel.ask(Ask::Open { folder: folder.id })?.0 {
            Reply::Opened(opened) => opened,
            Reply::No { text } => return Ok(no(text)),
            _ => return Ok(no("Accordion couldn't open that folder")),
        };
        let mut resync = None;
        for parameter in parameters {
            match parameter {
                SelectParameter::CondStore => self.condstore = true,
                SelectParameter::QResync {
                    uid_validity,
                    mod_sequence_value,
                    known_uids,
                    ..
                } => {
                    if !self.qresync {
                        return Ok(bad("Enable QRESYNC first"));
                    }
                    if uid_validity.get() == opened.uid_validity {
                        resync = Some((mod_sequence_value.get(), known_uids.clone()));
                    }
                }
            }
        }
        self.channel
            .line("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft $Forwarded)")?;
        let permanent = match read_only {
            true => "()",
            false => "(\\Answered \\Flagged \\Deleted \\Seen $Forwarded)",
        };
        self.channel
            .line(&format!("* OK [PERMANENTFLAGS {permanent}] Flags kept"))?;
        self.channel
            .line(&format!("* {} EXISTS", opened.messages.len()))?;
        self.channel.line("* 0 RECENT")?;
        if let Some(first) = opened.messages.iter().position(|entry| entry.1 & SEEN == 0) {
            self.channel
                .line(&format!("* OK [UNSEEN {}] First unseen", first + 1))?;
        }
        self.channel.line(&format!(
            "* OK [UIDVALIDITY {}] UIDs valid",
            opened.uid_validity
        ))?;
        self.channel
            .line(&format!("* OK [UIDNEXT {}] Next UID", opened.uid_next))?;
        self.channel
            .line(&format!("* OK [HIGHESTMODSEQ {}] Highest", opened.modseq))?;
        let mut selected = Selected {
            folder,
            read_only,
            uid_next: opened.uid_next,
            modseq: opened.modseq,
            messages: opened.messages,
            vanished: Vec::new(),
            facts: HashMap::new(),
        };
        if let Some((since, known)) = resync {
            let changes = match self
                .channel
                .ask(Ask::Since {
                    folder: selected.folder.id,
                    modseq: since,
                    uid_next: u32::MAX,
                })?
                .0
            {
                Reply::Changes(changes) => changes,
                _ => return Ok(no("Accordion couldn't look for changes")),
            };
            let largest = NonZeroU32::new(selected.uid_next.saturating_sub(1).max(1))
                .unwrap_or(NonZeroU32::MIN);
            let gone: Vec<u32> = changes
                .vanished
                .iter()
                .copied()
                .filter(|uid| selected.place(*uid).is_none())
                .filter(|uid| {
                    known
                        .as_ref()
                        .is_none_or(|known| contains(known, *uid, largest))
                })
                .collect();
            if !gone.is_empty() {
                self.channel
                    .line(&format!("* VANISHED (EARLIER) {}", uid_ranges(&gone)))?;
            }
            for (uid, bits, modseq) in changes.changed {
                if let Some(place) = selected.place(uid) {
                    let mut line = format!("* {} FETCH (UID {uid} FLAGS ", place + 1).into_bytes();
                    flags(&mut line, bits);
                    line.extend_from_slice(format!(" MODSEQ ({modseq}))\r\n").as_bytes());
                    self.channel.send(&line)?;
                }
            }
        }
        let _ = &mut selected;
        self.selected = Some(selected);
        Ok(Ok(match read_only {
            true => "[READ-ONLY] Opened".into(),
            false => "[READ-WRITE] Opened".into(),
        }))
    }

    /// IDLE: tells what changes until the app says DONE. `None` means hang
    /// up.
    fn idle(&mut self, tag: &str) -> io::Result<Option<Done>> {
        let _ = tag;
        self.channel.line("+ Waiting")?;
        self.refresh(Telling::All)?;
        self.channel.flush()?;
        loop {
            // Something the app sent already, or that comes while waiting.
            if !self.channel.waiting.is_empty() {
                let Some(incoming) = self.channel.next()? else {
                    return Ok(None);
                };
                let done = match incoming {
                    Incoming::Message(bytes) => match IdleDoneCodec::default().decode(&bytes) {
                        Ok(_) => Ok("Done waiting".into()),
                        Err(IdleDoneDecodeError::Incomplete | IdleDoneDecodeError::Failed) => {
                            bad("Say DONE to stop waiting")
                        }
                    },
                    Incoming::TooLong(_) => bad("Say DONE to stop waiting"),
                };
                return Ok(Some(done));
            }
            if !self.channel.fill()? {
                return Ok(None);
            }
            if self.channel.changed {
                self.refresh(Telling::All)?;
                self.channel.flush()?;
            }
        }
    }

    /// Asks what changed in the open folder, and tells the app what it's
    /// allowed to hear now.
    fn refresh(&mut self, telling: Telling) -> io::Result<()> {
        self.channel.changed = false;
        let Some(selected) = &self.selected else {
            return Ok(());
        };
        let ask = Ask::Since {
            folder: selected.folder.id,
            modseq: selected.modseq,
            uid_next: selected.uid_next,
        };
        let changes: Changes = match self.channel.ask(ask)?.0 {
            Reply::Changes(changes) => changes,
            // The folder may be gone, which the next command finds.
            _ => return Ok(()),
        };
        let condstore = self.condstore;
        let selected = self.selected.as_mut().expect("still open");
        let mut lines = Vec::new();
        let before = selected.messages.len();
        for (uid, bits, modseq) in changes.changed {
            match selected.place(uid) {
                Some(place) => {
                    let entry = &mut selected.messages[place];
                    if entry.1 == bits && entry.2 == modseq {
                        continue;
                    }
                    let flags_changed = entry.1 != bits;
                    *entry = (uid, bits, modseq);
                    if flags_changed || condstore {
                        let mut line =
                            format!("* {} FETCH (UID {uid} FLAGS ", place + 1).into_bytes();
                        flags(&mut line, bits);
                        if condstore {
                            line.extend_from_slice(format!(" MODSEQ ({modseq})").as_bytes());
                        }
                        line.extend_from_slice(b")\r\n");
                        lines.push(line);
                    }
                }
                None if uid > selected.last_uid() => selected.messages.push((uid, bits, modseq)),
                None => {}
            }
        }
        for uid in changes.vanished {
            if selected.place(uid).is_some() && !selected.vanished.contains(&uid) {
                selected.vanished.push(uid);
            }
        }
        // A message that came and went since the last look is never told.
        let mut quietly_gone = Vec::new();
        for &uid in &selected.vanished {
            if let Some(place) = selected.place(uid)
                && place >= before
            {
                quietly_gone.push(place);
            }
        }
        for place in quietly_gone.into_iter().rev() {
            let uid = selected.messages.remove(place).0;
            selected.vanished.retain(|gone| *gone != uid);
        }
        selected.uid_next = selected.uid_next.max(changes.uid_next);
        selected.modseq = selected.modseq.max(changes.modseq);
        let grew = selected.messages.len() != before;
        let count = selected.messages.len();
        for line in lines {
            self.channel.send(&line)?;
        }
        if telling == Telling::All {
            self.tell_vanished()?;
        }
        if grew {
            let count = self
                .selected
                .as_ref()
                .map_or(count, |selected| selected.messages.len());
            self.channel.line(&format!("* {count} EXISTS"))?;
        }
        Ok(())
    }

    /// Tells the app of messages that left the open folder.
    fn tell_vanished(&mut self) -> io::Result<()> {
        let qresync = self.qresync;
        let Some(selected) = self.selected.as_mut() else {
            return Ok(());
        };
        if selected.vanished.is_empty() {
            return Ok(());
        }
        let mut gone = std::mem::take(&mut selected.vanished);
        gone.sort_unstable();
        let mut lines = Vec::new();
        if qresync {
            for &uid in &gone {
                if let Some(place) = selected.place(uid) {
                    selected.messages.remove(place);
                }
            }
            lines.push(format!("* VANISHED {}", uid_ranges(&gone)));
        } else {
            // Highest first, so each number is right as it's said.
            let mut places: Vec<usize> =
                gone.iter().filter_map(|uid| selected.place(*uid)).collect();
            places.sort_unstable();
            for place in places.into_iter().rev() {
                selected.messages.remove(place);
                lines.push(format!("* {} EXPUNGE", place + 1));
            }
        }
        for line in lines {
            self.channel.line(&line)?;
        }
        Ok(())
    }

    /// The places in the open folder that a set names, in order.
    fn resolve(&self, set: &SequenceSet, uid: bool) -> Result<Vec<usize>, Refusal> {
        let Some(selected) = &self.selected else {
            return bad("Open a folder first");
        };
        let count = selected.messages.len();
        if uid {
            let largest = NonZeroU32::new(selected.last_uid()).unwrap_or(NonZeroU32::MIN);
            if count == 0 {
                return Ok(Vec::new());
            }
            // A large range is common, so each message is checked against
            // the set rather than each number in it.
            return Ok((0..count)
                .filter(|&place| contains(set, selected.messages[place].0, largest))
                .collect());
        }
        if count == 0 {
            return bad("The folder is empty");
        }
        let largest = count as u32;
        let mut places = std::collections::BTreeSet::new();
        for sequence in set.0.as_ref() {
            let value = |value: &SeqOrUid| match value {
                SeqOrUid::Value(value) => value.get(),
                SeqOrUid::Asterisk => largest,
            };
            let (start, end) = match sequence {
                Sequence::Single(one) => (value(one), value(one)),
                Sequence::Range(a, b) => {
                    let (a, b) = (value(a), value(b));
                    (a.min(b), a.max(b))
                }
            };
            if end > largest {
                return bad("No message has that number");
            }
            places.extend((start..=end).map(|seq| seq as usize - 1));
        }
        Ok(places.into_iter().collect())
    }

    fn fetch(
        &mut self,
        set: &SequenceSet,
        names: MacroOrMessageDataItemNames<'_>,
        uid: bool,
        modifiers: &[FetchModifier],
    ) -> io::Result<Done> {
        let mut places = match self.resolve(set, uid) {
            Ok(places) => places,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut items: Vec<MessageDataItemName<'_>> = match names {
            MacroOrMessageDataItemNames::Macro(Macro::All) => vec![
                MessageDataItemName::Flags,
                MessageDataItemName::InternalDate,
                MessageDataItemName::Rfc822Size,
                MessageDataItemName::Envelope,
            ],
            MacroOrMessageDataItemNames::Macro(Macro::Fast) => vec![
                MessageDataItemName::Flags,
                MessageDataItemName::InternalDate,
                MessageDataItemName::Rfc822Size,
            ],
            MacroOrMessageDataItemNames::Macro(Macro::Full) => vec![
                MessageDataItemName::Flags,
                MessageDataItemName::InternalDate,
                MessageDataItemName::Rfc822Size,
                MessageDataItemName::Envelope,
                MessageDataItemName::Body,
            ],
            MacroOrMessageDataItemNames::MessageDataItemNames(names) => names,
            MacroOrMessageDataItemNames::Macro(_) => vec![MessageDataItemName::Flags],
        };
        let mut changed_since = None;
        let mut vanished = false;
        for modifier in modifiers {
            match modifier {
                FetchModifier::ChangedSince(since) => changed_since = Some(since.get()),
                FetchModifier::Vanished => vanished = true,
            }
        }
        if vanished && (!uid || !self.qresync || changed_since.is_none()) {
            return Ok(bad(
                "VANISHED needs UID FETCH with CHANGEDSINCE, once QRESYNC is on",
            ));
        }
        if changed_since.is_some() {
            self.condstore = true;
        }
        if items
            .iter()
            .any(|item| matches!(item, MessageDataItemName::ModSeq))
        {
            self.condstore = true;
        }
        if changed_since.is_some()
            && !items
                .iter()
                .any(|item| matches!(item, MessageDataItemName::ModSeq))
        {
            items.push(MessageDataItemName::ModSeq);
        }
        if uid
            && !items
                .iter()
                .any(|item| matches!(item, MessageDataItemName::Uid))
        {
            items.insert(0, MessageDataItemName::Uid);
        }
        let selected = self.selected.as_ref().expect("resolved");
        if let Some(since) = changed_since {
            places.retain(|&place| selected.messages[place].2 > since);
        }
        if vanished {
            let since = changed_since.expect("checked");
            let folder = selected.folder.id;
            if let Reply::Changes(changes) = self
                .channel
                .ask(Ask::Since {
                    folder,
                    modseq: since,
                    uid_next: u32::MAX,
                })?
                .0
            {
                let largest = NonZeroU32::new(u32::MAX).expect("not zero");
                let selected = self.selected.as_ref().expect("resolved");
                let gone: Vec<u32> = changes
                    .vanished
                    .into_iter()
                    .filter(|uid| selected.place(*uid).is_none() && contains(set, *uid, largest))
                    .collect();
                if !gone.is_empty() {
                    self.channel
                        .line(&format!("* VANISHED (EARLIER) {}", uid_ranges(&gone)))?;
                }
            }
        }

        // Reading a body without PEEK marks the message seen first, so the
        // FETCH can say so.
        let selected = self.selected.as_ref().expect("resolved");
        let marks_seen = !selected.read_only
            && items.iter().any(|item| {
                matches!(
                    item,
                    MessageDataItemName::BodyExt { peek: false, .. }
                        | MessageDataItemName::Rfc822
                        | MessageDataItemName::Rfc822Text
                )
            });
        let mut newly_seen = HashSet::new();
        if marks_seen {
            let unseen: Vec<u32> = places
                .iter()
                .map(|&place| selected.messages[place])
                .filter(|entry| entry.1 & SEEN == 0)
                .map(|entry| entry.0)
                .collect();
            if !unseen.is_empty() {
                let folder = selected.folder.id;
                if let Reply::Flagged { changed, .. } = self
                    .channel
                    .ask(Ask::Flags {
                        folder,
                        uids: unseen,
                        add: SEEN,
                        remove: 0,
                        unchanged_since: None,
                    })?
                    .0
                {
                    let selected = self.selected.as_mut().expect("resolved");
                    for (uid, bits, modseq) in changed {
                        if let Some(place) = selected.place(uid) {
                            selected.messages[place] = (uid, bits, modseq);
                            newly_seen.insert(uid);
                        }
                    }
                }
            }
        }

        let needs_facts = items.iter().any(|item| {
            matches!(
                item,
                MessageDataItemName::InternalDate | MessageDataItemName::Rfc822Size
            )
        });
        let needs_contents = items.iter().any(|item| {
            matches!(
                item,
                MessageDataItemName::Envelope
                    | MessageDataItemName::Body
                    | MessageDataItemName::BodyStructure
                    | MessageDataItemName::BodyExt { .. }
                    | MessageDataItemName::Rfc822
                    | MessageDataItemName::Rfc822Header
                    | MessageDataItemName::Rfc822Text
                    | MessageDataItemName::Binary { .. }
                    | MessageDataItemName::BinarySize { .. }
            )
        });
        // An envelope or the header alone needs only the header.
        let header_only = items.iter().all(|item| match item {
            MessageDataItemName::BodyExt { section, .. } => matches!(
                section,
                Some(
                    Section::Header(None)
                        | Section::HeaderFields(None, _)
                        | Section::HeaderFieldsNot(None, _)
                )
            ),
            MessageDataItemName::Body
            | MessageDataItemName::BodyStructure
            | MessageDataItemName::Rfc822
            | MessageDataItemName::Rfc822Text
            | MessageDataItemName::Binary { .. }
            | MessageDataItemName::BinarySize { .. } => false,
            _ => true,
        });
        if needs_facts && !needs_contents {
            self.load_facts(&places)?;
        }

        let condstore = self.condstore;
        for place in places {
            let selected = self.selected.as_ref().expect("resolved");
            let Some(&(message_uid, bits, modseq)) = selected.messages.get(place) else {
                continue;
            };
            let folder = selected.folder.id;
            let (facts, contents) = if needs_contents {
                match self.channel.ask(Ask::Contents {
                    folder,
                    uid: message_uid,
                    header_only,
                })? {
                    (Reply::Contents { size, received_at }, bytes) => {
                        (Some((size, received_at)), bytes)
                    }
                    // Gone since: there's nothing to say about it.
                    _ => continue,
                }
            } else if needs_facts {
                match self
                    .selected
                    .as_ref()
                    .and_then(|selected| selected.facts.get(&message_uid))
                {
                    Some(facts) => (Some(facts.clone()), Vec::new()),
                    None => continue,
                }
            } else {
                (None, Vec::new())
            };
            let parsed = match items.iter().any(|item| {
                matches!(
                    item,
                    MessageDataItemName::Body | MessageDataItemName::BodyStructure
                )
            }) {
                true => MessageParser::default().parse(&contents),
                false => None,
            };
            let mut line = format!("* {} FETCH (", place + 1).into_bytes();
            let mut first = true;
            let mut said_flags = false;
            for item in &items {
                if !first {
                    line.push(b' ');
                }
                first = false;
                match item {
                    MessageDataItemName::Uid => {
                        line.extend_from_slice(format!("UID {message_uid}").as_bytes())
                    }
                    MessageDataItemName::Flags => {
                        line.extend_from_slice(b"FLAGS ");
                        flags(&mut line, bits);
                        said_flags = true;
                    }
                    MessageDataItemName::ModSeq => {
                        line.extend_from_slice(format!("MODSEQ ({modseq})").as_bytes())
                    }
                    MessageDataItemName::InternalDate => {
                        line.extend_from_slice(b"INTERNALDATE ");
                        let at = facts.as_ref().map(|facts| facts.1.as_str()).unwrap_or("");
                        string(&mut line, internal_date(at).as_bytes());
                    }
                    MessageDataItemName::Rfc822Size => {
                        let size = facts.as_ref().map_or(0, |facts| facts.0);
                        line.extend_from_slice(format!("RFC822.SIZE {size}").as_bytes());
                    }
                    MessageDataItemName::Envelope => {
                        line.extend_from_slice(b"ENVELOPE ");
                        envelope(&mut line, &contents[..header_end(&contents)]);
                    }
                    MessageDataItemName::Body | MessageDataItemName::BodyStructure => {
                        let extended = matches!(item, MessageDataItemName::BodyStructure);
                        line.extend_from_slice(if extended {
                            b"BODYSTRUCTURE "
                        } else {
                            b"BODY "
                        });
                        match &parsed {
                            Some(parsed) => {
                                body_structure(&mut line, &parsed.root_part(), extended)
                            }
                            None => line.extend_from_slice(
                                b"(\"text\" \"plain\" NIL NIL NIL \"7bit\" 0 0)",
                            ),
                        }
                    }
                    MessageDataItemName::Rfc822 => {
                        line.extend_from_slice(b"RFC822 ");
                        literal(&mut line, &contents);
                    }
                    MessageDataItemName::Rfc822Header => {
                        line.extend_from_slice(b"RFC822.HEADER ");
                        literal(&mut line, &contents[..header_end(&contents)]);
                    }
                    MessageDataItemName::Rfc822Text => {
                        line.extend_from_slice(b"RFC822.TEXT ");
                        literal(&mut line, &contents[header_end(&contents)..]);
                    }
                    MessageDataItemName::BodyExt {
                        section, partial, ..
                    } => {
                        let (part, wanted) = section_wanted(section.as_ref());
                        line.extend_from_slice(b"BODY[");
                        line.extend_from_slice(section_name(section.as_ref()).as_bytes());
                        line.push(b']');
                        let found = section_bytes(&contents, &part, &wanted);
                        match (found, partial) {
                            (Some(bytes), Some((start, length))) => {
                                let start_at = (*start as usize).min(bytes.len());
                                let end = start_at
                                    .saturating_add(length.get() as usize)
                                    .min(bytes.len());
                                line.extend_from_slice(format!("<{start}> ").as_bytes());
                                literal(&mut line, &bytes[start_at..end]);
                            }
                            (Some(bytes), None) => {
                                line.push(b' ');
                                literal(&mut line, &bytes);
                            }
                            (None, Some((start, _))) => {
                                line.extend_from_slice(format!("<{start}> NIL").as_bytes())
                            }
                            (None, None) => line.extend_from_slice(b" NIL"),
                        }
                    }
                    MessageDataItemName::Binary { .. } | MessageDataItemName::BinarySize { .. } => {
                        // Not offered (no BINARY capability), so not asked.
                        line.extend_from_slice(b"BODY[] NIL");
                    }
                }
            }
            if newly_seen.contains(&message_uid) && !said_flags {
                line.extend_from_slice(b" FLAGS ");
                flags(&mut line, bits);
                if condstore
                    && !items
                        .iter()
                        .any(|item| matches!(item, MessageDataItemName::ModSeq))
                {
                    line.extend_from_slice(format!(" MODSEQ ({modseq})").as_bytes());
                }
            }
            line.extend_from_slice(b")\r\n");
            self.channel.send(&line)?;
        }
        Ok(Ok("FETCH done".into()))
    }

    /// Sizes and arrival times for the messages at `places`, in batches.
    fn load_facts(&mut self, places: &[usize]) -> io::Result<()> {
        let Some(selected) = &self.selected else {
            return Ok(());
        };
        let folder = selected.folder.id;
        let missing: Vec<u32> = places
            .iter()
            .filter_map(|&place| selected.messages.get(place))
            .map(|entry| entry.0)
            .filter(|uid| !selected.facts.contains_key(uid))
            .collect();
        for chunk in missing.chunks(FACTS_AT_ONCE) {
            if let Reply::Facts { facts } = self
                .channel
                .ask(Ask::Facts {
                    folder,
                    uids: chunk.to_vec(),
                })?
                .0
            {
                let selected = self.selected.as_mut().expect("open");
                for (uid, size, at) in facts {
                    selected.facts.insert(uid, (size, at));
                }
            }
        }
        Ok(())
    }

    fn store(
        &mut self,
        set: &SequenceSet,
        kind: StoreType,
        response: StoreResponse,
        given: &[Flag<'_>],
        uid: bool,
        modifiers: &[StoreModifier],
    ) -> io::Result<Done> {
        let places = match self.resolve(set, uid) {
            Ok(places) => places,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selected = self.selected.as_ref().expect("resolved");
        if selected.read_only {
            return Ok(no("The folder is open to read only"));
        }
        let mut bits = 0;
        for flag in given {
            match flag {
                Flag::Seen => bits |= SEEN,
                Flag::Flagged => bits |= FLAGGED,
                Flag::Answered => bits |= ANSWERED,
                Flag::Keyword(keyword) if keyword.as_ref().eq_ignore_ascii_case("$Forwarded") => {
                    bits |= FORWARDED
                }
                Flag::Deleted => bits |= DELETED,
                // Drafts are Mail's to say, and other keywords aren't kept.
                _ => {}
            }
        }
        let unchanged_since = modifiers
            .iter()
            .map(|StoreModifier::UnchangedSince(since)| *since)
            .next();
        if unchanged_since.is_some() {
            self.condstore = true;
        }
        let kept = SEEN | FLAGGED | ANSWERED | FORWARDED | DELETED;
        let (add, remove) = match kind {
            StoreType::Add => (bits, 0),
            StoreType::Remove => (0, bits),
            StoreType::Replace => (bits, kept & !bits),
        };
        let uids: Vec<u32> = places
            .iter()
            .map(|&place| selected.messages[place].0)
            .collect();
        let folder = selected.folder.id;
        let (changed, modified) = match self
            .channel
            .ask(Ask::Flags {
                folder,
                uids: uids.clone(),
                add,
                remove,
                unchanged_since,
            })?
            .0
        {
            Reply::Flagged { changed, modified } => (changed, modified),
            Reply::No { text } => return Ok(no(text)),
            _ => return Ok(no("Accordion couldn't change those flags")),
        };
        let condstore = self.condstore;
        let selected = self.selected.as_mut().expect("resolved");
        let changed: BTreeMap<u32, Entry> =
            changed.into_iter().map(|entry| (entry.0, entry)).collect();
        let mut lines = Vec::new();
        for &message_uid in &uids {
            let Some(place) = selected.place(message_uid) else {
                continue;
            };
            if let Some(entry) = changed.get(&message_uid) {
                selected.messages[place] = *entry;
            }
            if modified.contains(&message_uid) {
                continue;
            }
            let (_, bits, modseq) = selected.messages[place];
            let silent = matches!(response, StoreResponse::Silent);
            if silent && !(condstore && changed.contains_key(&message_uid)) {
                continue;
            }
            let mut line = format!("* {} FETCH (", place + 1).into_bytes();
            let mut parts: Vec<Vec<u8>> = Vec::new();
            if !silent {
                let mut part = b"FLAGS ".to_vec();
                flags(&mut part, bits);
                parts.push(part);
            }
            if uid {
                parts.push(format!("UID {message_uid}").into_bytes());
            }
            if condstore {
                parts.push(format!("MODSEQ ({modseq})").into_bytes());
            }
            line.extend_from_slice(&parts.join(&b' '));
            line.extend_from_slice(b")\r\n");
            lines.push(line);
        }
        for line in lines {
            self.channel.send(&line)?;
        }
        if !modified.is_empty() {
            let selected = self.selected.as_ref().expect("resolved");
            let numbers: Vec<u32> = match uid {
                true => modified.clone(),
                false => modified
                    .iter()
                    .filter_map(|uid| selected.place(*uid))
                    .map(|place| place as u32 + 1)
                    .collect(),
            };
            return Ok(Ok(format!(
                "[MODIFIED {}] Some changed since",
                uid_ranges(&numbers)
            )));
        }
        Ok(Ok("STORE done".into()))
    }

    /// COPY, or with `copy` false, MOVE.
    fn copy(
        &mut self,
        set: &SequenceSet,
        mailbox: &Mailbox<'_>,
        uid: bool,
        copy: bool,
    ) -> io::Result<Done> {
        let places = match self.resolve(set, uid) {
            Ok(places) => places,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selected = self.selected.as_ref().expect("resolved");
        if !copy && selected.read_only {
            return Ok(no("The folder is open to read only"));
        }
        let uids: Vec<u32> = places
            .iter()
            .map(|&place| selected.messages[place].0)
            .collect();
        let from = selected.folder.id;
        let Ok(to) = self.find_folder(mailbox)? else {
            return Ok(no("[TRYCREATE] There's no folder by that name"));
        };
        let verb = if copy { "Copied" } else { "Moved" };
        if uids.is_empty() {
            return Ok(Ok(format!("{verb} nothing")));
        }
        let ask = Ask::Move {
            from,
            uids,
            to: to.id,
            copy,
        };
        let (uid_validity, copied, gone) = match self.channel.ask(ask)?.0 {
            Reply::Moved {
                uid_validity,
                copied,
                gone,
            } => (uid_validity, copied, gone),
            Reply::No { text } => return Ok(no(text)),
            _ => return Ok(no("Accordion couldn't do that")),
        };
        // Look again once it's done, for what else changed.
        self.channel.changed = true;
        let code = match copied.is_empty() {
            true => String::new(),
            false => {
                let (from, to) = copy_uids(&copied);
                format!("[COPYUID {uid_validity} {from} {to}] ")
            }
        };
        if copy {
            return Ok(Ok(format!("{code}{verb}")));
        }
        if !code.is_empty() {
            self.channel.line(&format!("* OK {code}{verb}"))?;
        }
        // MOVE tells what left at once.
        let selected = self.selected.as_mut().expect("resolved");
        for uid in gone {
            if selected.place(uid).is_some() && !selected.vanished.contains(&uid) {
                selected.vanished.push(uid);
            }
        }
        self.tell_vanished()?;
        Ok(Ok(verb.into()))
    }

    /// EXPUNGE, UID EXPUNGE with a set, or CLOSE's quiet one.
    fn expunge(&mut self, set: Option<&SequenceSet>, quiet: bool) -> io::Result<Done> {
        let Some(selected) = &self.selected else {
            return Ok(bad("Open a folder first"));
        };
        if selected.read_only {
            return Ok(no("The folder is open to read only"));
        }
        let folder = selected.folder.id;
        let uids = match set {
            None => None,
            Some(set) => {
                let places = match self.resolve(set, true) {
                    Ok(places) => places,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                let selected = self.selected.as_ref().expect("resolved");
                let uids: Vec<u32> = places
                    .iter()
                    .map(|&place| selected.messages[place].0)
                    .collect();
                if uids.is_empty() {
                    return Ok(Ok("Nothing to expunge".into()));
                }
                Some(uids)
            }
        };
        let gone = match self.channel.ask(Ask::Expunge { folder, uids })?.0 {
            Reply::Expunged { gone } => gone,
            Reply::No { text } => return Ok(no(text)),
            _ => return Ok(no("Accordion couldn't do that")),
        };
        self.channel.changed = true;
        if !quiet {
            let selected = self.selected.as_mut().expect("still open");
            for uid in gone {
                if selected.place(uid).is_some() && !selected.vanished.contains(&uid) {
                    selected.vanished.push(uid);
                }
            }
            self.tell_vanished()?;
        }
        Ok(Ok("Expunged".into()))
    }

    /// APPEND: keeps a message the app saves, such as a draft.
    fn append(
        &mut self,
        mailbox: &Mailbox<'_>,
        given: &[Flag<'_>],
        date: Option<&DateTime>,
        message: &[u8],
    ) -> io::Result<Done> {
        let Ok(folder) = self.find_folder(mailbox)? else {
            return Ok(no("[TRYCREATE] There's no folder by that name"));
        };
        let mut bits = 0;
        for flag in given {
            match flag {
                Flag::Seen => bits |= SEEN,
                Flag::Flagged => bits |= FLAGGED,
                Flag::Answered => bits |= ANSWERED,
                Flag::Draft => bits |= DRAFT,
                Flag::Keyword(keyword) if keyword.as_ref().eq_ignore_ascii_case("$Forwarded") => {
                    bits |= FORWARDED
                }
                _ => {}
            }
        }
        // For telling a copy of what Mail sent, which Mail kept already.
        let message_id = match folder.role.as_deref() {
            Some("sent") => MessageParser::default()
                .parse_headers(message)
                .and_then(|parsed| parsed.message_id().map(str::to_owned)),
            _ => None,
        };
        let ask = Ask::Append {
            folder: folder.id,
            flags: bits,
            date: date.map(|date| date.as_ref().timestamp()),
            message_id,
        };
        match self.channel.ask_with(ask, message.to_vec())?.0 {
            Reply::Appended { uid_validity, uid } => {
                if self
                    .selected
                    .as_ref()
                    .is_some_and(|selected| selected.folder.id == folder.id)
                {
                    self.channel.changed = true;
                }
                Ok(Ok(format!("[APPENDUID {uid_validity} {uid}] Saved")))
            }
            Reply::No { text } => Ok(no(text)),
            _ => Ok(no("Accordion couldn't save that")),
        }
    }

    /// The label a folder name from the app stands for, if a new folder
    /// can have it: labels don't go inside Mail's own folders.
    fn label_name(&mut self, mailbox: &Mailbox<'_>) -> io::Result<Result<String, Refusal>> {
        let raw = match mailbox {
            Mailbox::Inbox => {
                return Ok(no(
                    "[ALREADYEXISTS] There's already a folder with that name",
                ));
            }
            Mailbox::Other(other) => String::from_utf8_lossy(other.inner().as_ref()).into_owned(),
        };
        // A slash at the end only says more may go inside.
        let name = decode_utf7(raw.trim_end_matches('/'));
        if let Err(refusal) = self.load_folders()? {
            return Ok(Err(refusal));
        }
        let top = name.split('/').next().unwrap_or_default();
        let own = self
            .folders
            .iter()
            .find(|folder| folder.role.is_some() && folder.name.eq_ignore_ascii_case(top));
        Ok(match own {
            Some(_) if top.len() == name.len() => {
                no("[ALREADYEXISTS] There's already a folder with that name")
            }
            Some(folder) => no(format!("[CANNOT] Folders can't go inside {}", folder.name)),
            None => Ok(name),
        })
    }

    fn create(&mut self, mailbox: &Mailbox<'_>) -> io::Result<Done> {
        let name = match self.label_name(mailbox)? {
            Ok(name) => name,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.changed_folders(Ask::Create { name }, "Created")
    }

    fn rename(&mut self, from: &Mailbox<'_>, to: &Mailbox<'_>) -> io::Result<Done> {
        let folder = match self.find_folder(from)? {
            Ok(folder) => folder,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if folder.role.is_some() {
            return Ok(no(format!("[CANNOT] {} can't be renamed", folder.name)));
        }
        let name = match self.label_name(to)? {
            Ok(name) => name,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.changed_folders(
            Ask::Rename {
                folder: folder.id,
                name,
            },
            "Renamed",
        )
    }

    fn delete(&mut self, mailbox: &Mailbox<'_>) -> io::Result<Done> {
        let folder = match self.find_folder(mailbox)? {
            Ok(folder) => folder,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if folder.role.is_some() {
            return Ok(no(format!("[CANNOT] {} can't be deleted", folder.name)));
        }
        self.changed_folders(Ask::Delete { folder: folder.id }, "Deleted")
    }

    /// Asks for a change to the person's folders.
    fn changed_folders(&mut self, ask: Ask, done: &str) -> io::Result<Done> {
        match self.channel.ask(ask)?.0 {
            Reply::Done => {
                if let Err(refusal) = self.load_folders()? {
                    return Ok(Err(refusal));
                }
                Ok(Ok(done.into()))
            }
            Reply::No { text } => Ok(no(text)),
            _ => Ok(no("Accordion couldn't change that folder")),
        }
    }

    fn search(&mut self, criteria: &[SearchKey<'_>], uid: bool) -> io::Result<Done> {
        if self.selected.is_none() {
            return Ok(bad("Open a folder first"));
        }
        let key = SearchKey::And(
            imap_codec::imap_types::core::Vec1::try_from(criteria.to_vec())
                .expect("a search has a key"),
        );
        let mut needs = Needs::default();
        needs.look(&key);
        if needs.modseq {
            self.condstore = true;
        }
        // Ask the server's index once for each text it names.
        let folder = self.selected.as_ref().expect("open").folder.id;
        let mut found: HashMap<(Field, String), HashSet<u32>> = HashMap::new();
        for (field, text) in &needs.texts {
            if found.contains_key(&(*field, text.clone())) {
                continue;
            }
            let uids = match self
                .channel
                .ask(Ask::Search {
                    folder,
                    field: *field,
                    text: text.clone(),
                })?
                .0
            {
                Reply::Uids { uids } => uids,
                Reply::No { text } => return Ok(no(text)),
                _ => return Ok(no("Accordion couldn't search")),
            };
            found.insert((*field, text.clone()), uids.into_iter().collect());
        }
        let count = self.selected.as_ref().expect("open").messages.len();
        if needs.facts {
            let places: Vec<usize> = (0..count).collect();
            self.load_facts(&places)?;
        }
        if needs.headers && count > MAX_HEADER_SEARCH {
            return Ok(no(
                "[LIMIT] That search reads too many messages. Search for words instead.",
            ));
        }
        let mut matched = Vec::new();
        let mut highest = 0;
        for place in 0..count {
            let selected = self.selected.as_ref().expect("open");
            let entry = selected.messages[place];
            let header = match needs.headers {
                true => {
                    match self.channel.ask(Ask::Contents {
                        folder,
                        uid: entry.0,
                        header_only: true,
                    })? {
                        (Reply::Contents { .. }, bytes) => Some(bytes),
                        _ => continue,
                    }
                }
                false => None,
            };
            let selected = self.selected.as_ref().expect("open");
            let context = Context {
                selected,
                place,
                entry,
                found: &found,
                header: header.as_deref(),
            };
            if context.matches(&key) {
                matched.push(if uid { entry.0 } else { place as u32 + 1 });
                highest = highest.max(entry.2);
            }
        }
        let mut line = String::from("* SEARCH");
        for number in &matched {
            line.push_str(&format!(" {number}"));
        }
        if needs.modseq && !matched.is_empty() {
            line.push_str(&format!(" (MODSEQ {highest})"));
        }
        self.channel.line(&line)?;
        Ok(Ok("SEARCH done".into()))
    }
}

/// The special-use attribute for one of Mail's own folders.
fn special_use(role: &str) -> Option<&'static str> {
    match role {
        "drafts" => Some("\\Drafts"),
        "sent" => Some("\\Sent"),
        "archive" => Some("\\Archive"),
        "spam" => Some("\\Junk"),
        "trash" => Some("\\Trash"),
        _ => None,
    }
}

fn io_refusal(err: io::Error) -> Refusal {
    Refusal::No(format!("[UNAVAILABLE] {err}"))
}

/// COPYUID's two sets, in the same order: runs where both go up by one
/// are written as ranges.
fn copy_uids(pairs: &[(u32, u32)]) -> (String, String) {
    let mut runs: Vec<((u32, u32), (u32, u32))> = Vec::new();
    for &(from, to) in pairs {
        match runs.last_mut() {
            Some((a, b)) if from == a.1 + 1 && to == b.1 + 1 => {
                a.1 = from;
                b.1 = to;
            }
            _ => runs.push(((from, from), (to, to))),
        }
    }
    let write = |(start, end): (u32, u32)| match start == end {
        true => start.to_string(),
        false => format!("{start}:{end}"),
    };
    let from: Vec<String> = runs.iter().map(|run| write(run.0)).collect();
    let to: Vec<String> = runs.iter().map(|run| write(run.1)).collect();
    (from.join(","), to.join(","))
}

/// Whether `set` holds `number`, where `*` is `largest`.
fn contains(set: &SequenceSet, number: u32, largest: NonZeroU32) -> bool {
    set.0.as_ref().iter().any(|sequence| {
        let value = |value: &SeqOrUid| match value {
            SeqOrUid::Value(value) => value.get(),
            SeqOrUid::Asterisk => largest.get(),
        };
        match sequence {
            Sequence::Single(one) => value(one) == number,
            Sequence::Range(a, b) => {
                let (a, b) = (value(a), value(b));
                (a.min(b)..=a.max(b)).contains(&number)
            }
        }
    })
}

/// Numbers as IMAP's compact ranges, such as `1:3,7`.
fn uid_ranges(numbers: &[u32]) -> String {
    let mut sorted = numbers.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts = Vec::new();
    let mut at = 0;
    while at < sorted.len() {
        let start = sorted[at];
        let mut end = start;
        while at + 1 < sorted.len() && sorted[at + 1] == end + 1 {
            at += 1;
            end = sorted[at];
        }
        parts.push(match start == end {
            true => start.to_string(),
            false => format!("{start}:{end}"),
        });
        at += 1;
    }
    parts.join(",")
}

/// A section's part numbers and what's wanted of it.
fn section_wanted(section: Option<&Section<'_>>) -> (Vec<u32>, Wanted) {
    let numbers = |part: &imap_codec::imap_types::fetch::Part| {
        part.0.as_ref().iter().map(|n| n.get()).collect()
    };
    let names =
        |names: &imap_codec::imap_types::core::Vec1<imap_codec::imap_types::core::AString<'_>>| {
            names
                .as_ref()
                .iter()
                .map(|name| name.as_ref().to_vec())
                .collect()
        };
    match section {
        None => (Vec::new(), Wanted::Whole),
        Some(Section::Part(part)) => (numbers(part), Wanted::Whole),
        Some(Section::Header(part)) => (
            part.as_ref().map(numbers).unwrap_or_default(),
            Wanted::Header,
        ),
        Some(Section::HeaderFields(part, fields)) => (
            part.as_ref().map(numbers).unwrap_or_default(),
            Wanted::Fields {
                names: names(fields),
                not: false,
            },
        ),
        Some(Section::HeaderFieldsNot(part, fields)) => (
            part.as_ref().map(numbers).unwrap_or_default(),
            Wanted::Fields {
                names: names(fields),
                not: true,
            },
        ),
        Some(Section::Text(part)) => (part.as_ref().map(numbers).unwrap_or_default(), Wanted::Text),
        Some(Section::Mime(part)) => (numbers(part), Wanted::Mime),
    }
}

/// A section as the reply names it, such as `1.2.MIME`.
fn section_name(section: Option<&Section<'_>>) -> String {
    let numbers = |part: &imap_codec::imap_types::fetch::Part| {
        part.0
            .as_ref()
            .iter()
            .map(|n| n.get().to_string())
            .collect::<Vec<_>>()
            .join(".")
    };
    let with = |part: &Option<imap_codec::imap_types::fetch::Part>, name: &str| match part {
        Some(part) => format!("{}.{name}", numbers(part)),
        None => name.to_owned(),
    };
    // Field names go back as they came, as atoms where they can be.
    let fields =
        |names: &imap_codec::imap_types::core::Vec1<imap_codec::imap_types::core::AString<'_>>| {
            let mut out = Vec::new();
            for (index, name) in names.as_ref().iter().enumerate() {
                if index > 0 {
                    out.push(b' ');
                }
                let name: &[u8] = name.as_ref();
                let atom = !name.is_empty()
                    && name
                        .iter()
                        .all(|&b| b.is_ascii_graphic() && !b"(){%*\\\"]".contains(&b));
                match atom {
                    true => out.extend_from_slice(name),
                    false => string(&mut out, name),
                }
            }
            String::from_utf8_lossy(&out).into_owned()
        };
    match section {
        None => String::new(),
        Some(Section::Part(part)) => numbers(part),
        Some(Section::Header(part)) => with(part, "HEADER"),
        Some(Section::HeaderFields(part, names)) => {
            format!("{} ({})", with(part, "HEADER.FIELDS"), fields(names))
        }
        Some(Section::HeaderFieldsNot(part, names)) => {
            format!("{} ({})", with(part, "HEADER.FIELDS.NOT"), fields(names))
        }
        Some(Section::Text(part)) => with(part, "TEXT"),
        Some(Section::Mime(part)) => format!("{}.MIME", numbers(part)),
    }
}

/// What a search needs beyond the open folder's flags.
#[derive(Default)]
struct Needs {
    texts: Vec<(Field, String)>,
    facts: bool,
    headers: bool,
    modseq: bool,
}

impl Needs {
    fn look(&mut self, key: &SearchKey<'_>) {
        let text = |value: &imap_codec::imap_types::core::AString<'_>| {
            String::from_utf8_lossy(value.as_ref()).into_owned()
        };
        match key {
            SearchKey::And(keys) => keys.as_ref().iter().for_each(|key| self.look(key)),
            SearchKey::Not(key) => self.look(key),
            SearchKey::Or(a, b) => {
                self.look(a);
                self.look(b);
            }
            SearchKey::From(value) => self.texts.push((Field::From, text(value))),
            SearchKey::To(value) | SearchKey::Cc(value) | SearchKey::Bcc(value) => {
                self.texts.push((Field::Recipients, text(value)));
            }
            SearchKey::Subject(value) => self.texts.push((Field::Subject, text(value))),
            SearchKey::Body(value) => self.texts.push((Field::Body, text(value))),
            SearchKey::Text(value) => self.texts.push((Field::Text, text(value))),
            SearchKey::Larger(_)
            | SearchKey::Smaller(_)
            | SearchKey::Before(_)
            | SearchKey::On(_)
            | SearchKey::Since(_) => self.facts = true,
            SearchKey::Header(..)
            | SearchKey::SentBefore(_)
            | SearchKey::SentOn(_)
            | SearchKey::SentSince(_) => {
                self.headers = true;
            }
            SearchKey::ModSequence { .. } => self.modseq = true,
            _ => {}
        }
    }
}

/// One message, for checking it against a search.
struct Context<'a> {
    selected: &'a Selected,
    place: usize,
    entry: Entry,
    found: &'a HashMap<(Field, String), HashSet<u32>>,
    header: Option<&'a [u8]>,
}

impl Context<'_> {
    fn matches(&self, key: &SearchKey<'_>) -> bool {
        let (uid, bits, modseq) = self.entry;
        let text = |field: Field, value: &imap_codec::imap_types::core::AString<'_>| {
            let value = String::from_utf8_lossy(value.as_ref()).into_owned();
            self.found
                .get(&(field, value))
                .is_some_and(|uids| uids.contains(&uid))
        };
        let facts = self.selected.facts.get(&uid);
        let day = || facts.and_then(|facts| facts.1.get(..10).map(str::to_owned));
        let sent = || {
            let header = self.header?;
            let date = MessageParser::default().parse(header)?.date()?;
            Some(format!(
                "{:04}-{:02}-{:02}",
                date.year, date.month, date.day
            ))
        };
        let date_of =
            |date: &imap_codec::imap_types::datetime::NaiveDate| date.as_ref().to_string();
        match key {
            SearchKey::And(keys) => keys.as_ref().iter().all(|key| self.matches(key)),
            SearchKey::Or(a, b) => self.matches(a) || self.matches(b),
            SearchKey::Not(key) => !self.matches(key),
            SearchKey::All | SearchKey::Old => true,
            SearchKey::New | SearchKey::Recent => false,
            SearchKey::Deleted => bits & DELETED != 0,
            SearchKey::Undeleted => bits & DELETED == 0,
            SearchKey::Seen => bits & SEEN != 0,
            SearchKey::Unseen => bits & SEEN == 0,
            SearchKey::Flagged => bits & FLAGGED != 0,
            SearchKey::Unflagged => bits & FLAGGED == 0,
            SearchKey::Answered => bits & ANSWERED != 0,
            SearchKey::Unanswered => bits & ANSWERED == 0,
            SearchKey::Draft => bits & DRAFT != 0,
            SearchKey::Undraft => bits & DRAFT == 0,
            SearchKey::Keyword(keyword) => {
                keyword.as_ref().eq_ignore_ascii_case("$Forwarded") && bits & FORWARDED != 0
            }
            SearchKey::Unkeyword(keyword) => {
                !(keyword.as_ref().eq_ignore_ascii_case("$Forwarded") && bits & FORWARDED != 0)
            }
            SearchKey::SequenceSet(set) => {
                let largest =
                    NonZeroU32::new(self.selected.messages.len() as u32).unwrap_or(NonZeroU32::MIN);
                contains(set, self.place as u32 + 1, largest)
            }
            SearchKey::Uid(set) => {
                let largest = NonZeroU32::new(self.selected.last_uid()).unwrap_or(NonZeroU32::MIN);
                contains(set, uid, largest)
            }
            SearchKey::ModSequence { modseq: wanted, .. } => modseq >= *wanted,
            SearchKey::From(value) => text(Field::From, value),
            SearchKey::To(value) | SearchKey::Cc(value) | SearchKey::Bcc(value) => {
                text(Field::Recipients, value)
            }
            SearchKey::Subject(value) => text(Field::Subject, value),
            SearchKey::Body(value) => text(Field::Body, value),
            SearchKey::Text(value) => text(Field::Text, value),
            SearchKey::Larger(size) => facts.is_some_and(|facts| facts.0 > u64::from(*size)),
            SearchKey::Smaller(size) => facts.is_some_and(|facts| facts.0 < u64::from(*size)),
            SearchKey::Before(date) => day().is_some_and(|day| day < date_of(date)),
            SearchKey::On(date) => day().is_some_and(|day| day == date_of(date)),
            SearchKey::Since(date) => day().is_some_and(|day| day >= date_of(date)),
            SearchKey::SentBefore(date) => sent().is_some_and(|day| day < date_of(date)),
            SearchKey::SentOn(date) => sent().is_some_and(|day| day == date_of(date)),
            SearchKey::SentSince(date) => sent().is_some_and(|day| day >= date_of(date)),
            SearchKey::Header(name, value) => {
                let Some(header) = self.header else {
                    return false;
                };
                let fields = header_fields(header);
                let name = String::from_utf8_lossy(name.as_ref()).into_owned();
                let wanted = value.as_ref().to_ascii_lowercase();
                fields
                    .iter()
                    .filter(|(found, _)| found.eq_ignore_ascii_case(name.as_bytes()))
                    .any(|(_, value)| {
                        wanted.is_empty()
                            || value
                                .to_ascii_lowercase()
                                .windows(wanted.len())
                                .any(|w| w == wanted)
                    })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_compact_ranges() {
        assert_eq!(uid_ranges(&[7, 1, 2, 3, 9, 10]), "1:3,7,9:10");
        assert_eq!(uid_ranges(&[4]), "4");
    }

    #[test]
    fn pairs_copied_uids_in_order() {
        assert_eq!(
            copy_uids(&[(1, 10), (2, 11), (3, 12), (5, 4), (6, 13)]),
            ("1:3,5,6".into(), "10:12,4,13".into())
        );
        assert_eq!(copy_uids(&[(7, 7)]), ("7".into(), "7".into()));
    }

    #[test]
    fn knows_whats_in_a_set() {
        let (_, command) = CommandCodec::default()
            .decode(b"a FETCH 1:3,7,10:* FLAGS\r\n")
            .unwrap();
        let CommandBody::Fetch {
            sequence_set: set, ..
        } = command.body
        else {
            panic!("a fetch");
        };
        let largest = NonZeroU32::new(12).unwrap();
        for (number, inside) in [(1, true), (4, false), (7, true), (11, true), (13, false)] {
            assert_eq!(contains(&set, number, largest), inside, "{number}");
        }
    }

    #[test]
    fn names_sections_as_asked() {
        let (_, command) = CommandCodec::default()
            .decode(b"a FETCH 1 (BODY.PEEK[HEADER.FIELDS (From \"To\")] BODY[1.2.MIME] BODY[])\r\n")
            .unwrap();
        let CommandBody::Fetch {
            macro_or_item_names: MacroOrMessageDataItemNames::MessageDataItemNames(names),
            ..
        } = command.body
        else {
            panic!("a fetch");
        };
        let sections: Vec<String> = names
            .iter()
            .map(|name| match name {
                MessageDataItemName::BodyExt { section, .. } => section_name(section.as_ref()),
                _ => panic!("a body"),
            })
            .collect();
        assert_eq!(sections, ["HEADER.FIELDS (From To)", "1.2.MIME", ""]);
    }
}
