//! Fetching mail from another account over IMAP (RFC 3501), for
//! [`crate::linked`].
//!
//! Only what fetching needs: signing in, listing folders, finding and
//! fetching messages, and adding one to a folder, with Gmail's extensions
//! where the server has them. It runs in the server, as the SMTP client
//! does, and looks at nothing in a message but one header: each is kept
//! whole and read by the reader in the sandbox. Answers have limits, and
//! the connection is always encrypted, with a certificate valid for the
//! server's name, before the password goes.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use accordion_module::Internet;
use base64ct::{Base64, Encoding};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::message::MAX_MESSAGE;
use crate::smtp::{Connection, first_few, tls_connect, within};
use crate::tls::Check;

/// The port that starts encrypted. Others ask for encryption (STARTTLS).
pub(crate) const ENCRYPTED_PORT: u16 = 993;

const CONNECT: Duration = Duration::from_secs(30);

/// How long a server may take over one answer, or one message for each
/// megabyte.
const ANSWER: Duration = Duration::from_secs(120);
const PER_MEGABYTE: Duration = Duration::from_secs(10);

/// The longest line of an answer, apart from the messages in it. A list of
/// every message in a large folder is one line.
const MAX_LINE: u64 = 8 << 20;

/// The most one answer can hold: a message, and room for what's around it.
const MAX_LITERAL: usize = MAX_MESSAGE as usize + (1 << 20);
const MAX_ANSWER: usize = MAX_LITERAL + (8 << 20);

/// How much of what a server said people are shown.
const MAX_SAID: usize = 400;

/// Why talking to a server didn't work.
#[derive(Debug)]
pub(crate) enum Failed {
    /// It couldn't be reached, or stopped answering.
    Broken(io::Error),
    /// It doesn't offer encryption, or its certificate isn't valid.
    Insecure(String),
    /// It didn't accept the username and password.
    SignIn(String),
    /// It refused something else, with what it said.
    Said(String),
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Broken(err) => write!(f, "{err}"),
            Self::Insecure(why) | Self::SignIn(why) | Self::Said(why) => f.write_str(why),
        }
    }
}

impl From<io::Error> for Failed {
    fn from(err: io::Error) -> Self {
        Self::Broken(err)
    }
}

/// A piece of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Atom(String),
    /// A quoted string or a literal.
    Text(Vec<u8>),
    List(Vec<Value>),
    Nil,
}

impl Value {
    fn atom(&self) -> Option<&str> {
        match self {
            Self::Atom(atom) => Some(atom),
            _ => None,
        }
    }

    /// An atom or a string, as text.
    fn text(&self) -> Option<String> {
        match self {
            Self::Atom(atom) => Some(atom.clone()),
            Self::Text(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            _ => None,
        }
    }

    fn number(&self) -> Option<u64> {
        self.atom()?.parse().ok()
    }

    fn list(&self) -> &[Value] {
        match self {
            Self::List(values) => values,
            _ => &[],
        }
    }
}

/// How a status answer went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Ok,
    No,
    Bad,
    Bye,
    Preauth,
}

/// One answer from a server.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Line {
    /// Go on: the server waits for more of a command.
    Continue,
    Status {
        /// `None` for one that isn't the end of a command.
        tag: Option<String>,
        status: Status,
        /// What's in brackets after the status, such as `UIDVALIDITY 3`.
        code: Vec<Value>,
        text: String,
    },
    Data {
        /// Such as a message's number, in `* 12 FETCH (...)`.
        number: Option<u64>,
        /// In uppercase, such as `FETCH` or `LIST`.
        name: String,
        values: Vec<Value>,
    },
}

/// A folder on the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Folder {
    /// As the server names it, for asking for it.
    pub name: String,
    pub delimiter: Option<char>,
    /// In lowercase, such as `\sent` or `\noselect`.
    pub flags: Vec<String>,
}

impl Folder {
    /// Its name as people read it, with a slash between a folder and the
    /// one it's in.
    pub(crate) fn shown(&self) -> String {
        let name = decode_utf7(&self.name);
        match self.delimiter {
            Some(delimiter) if delimiter != '/' => name.replace(delimiter, "/"),
            _ => name,
        }
    }

    pub(crate) fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|known| known == flag)
    }
}

/// A folder, once it's chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Opened {
    pub uid_validity: u32,
    /// The UID the next message will have, if the server says.
    pub uid_next: Option<u32>,
    pub exists: u32,
}

/// What's known of a message before fetching it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct About {
    pub uid: u32,
    /// In lowercase, such as `\seen`.
    pub flags: Vec<String>,
    /// When the server got it, in seconds since 1970.
    pub received: Option<i64>,
    pub size: u64,
    /// Its Message-ID, without the angle brackets.
    pub message_id: Option<String>,
    /// Gmail's ID for it, conversation, and labels.
    pub gmail: Option<Gmail>,
}

impl About {
    pub(crate) fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|known| known == flag)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Gmail {
    pub id: String,
    pub thread: String,
    /// As Gmail names them, such as `\Inbox` or `Work/Invoices`.
    pub labels: Vec<String>,
}

/// A conversation with an IMAP server, signed in.
pub(crate) struct Session {
    io: BufReader<Box<dyn Connection>>,
    tag: u32,
    capabilities: BTreeSet<String>,
    host: String,
}

/// Where a server is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Server {
    pub host: String,
    pub port: u16,
}

impl Session {
    /// Connects to the first address of `server` that answers, encrypted,
    /// and signs in.
    pub(crate) async fn open(
        internet: &dyn Internet,
        server: &Server,
        username: &str,
        password: &str,
    ) -> Result<Self, Failed> {
        let addresses = internet
            .addresses(&server.host)
            .await
            .map_err(|err| Failed::Broken(io::Error::other(err.to_string())))?;
        let mut last = None;
        for address in first_few(addresses) {
            let to = SocketAddr::new(address, server.port);
            match Self::open_at(internet, to, server).await {
                Ok(mut session) => {
                    session.sign_in(username, password).await?;
                    return Ok(session);
                }
                Err(Failed::Broken(err)) => last = Some(err),
                Err(failed) => return Err(failed),
            }
        }
        Err(Failed::Broken(last.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "no address")
        })))
    }

    async fn open_at(
        internet: &dyn Internet,
        to: SocketAddr,
        server: &Server,
    ) -> Result<Self, Failed> {
        let insecure = |err: io::Error| {
            Failed::Insecure(format!(
                "{}'s certificate isn't valid for its name, so Accordion didn't send it the \
                 password ({err}).",
                server.host
            ))
        };
        let stream = within(CONNECT, internet.connect(to)).await?;
        let encrypted = server.port == ENCRYPTED_PORT;
        let io: Box<dyn Connection> = match encrypted {
            true => Box::new(
                tls_connect(&server.host, &Check::Valid, stream)
                    .await
                    .map_err(insecure)?,
            ),
            false => Box::new(stream),
        };
        let mut session = Self {
            io: BufReader::new(io),
            tag: 0,
            capabilities: BTreeSet::new(),
            host: server.host.clone(),
        };
        session.greeted().await?;
        if !encrypted {
            session.capability().await?;
            if !session.can("STARTTLS") {
                return Err(Failed::Insecure(format!(
                    "{} doesn't offer encryption, so Accordion didn't send it the password.",
                    server.host
                )));
            }
            session.run(&[Part::Text("STARTTLS")], ANSWER).await?;
            // Anything already here came in the clear, so it isn't the
            // server's.
            if !session.io.buffer().is_empty() {
                return Err(io::Error::other("more came before encryption began").into());
            }
            let stream = tls_connect(&server.host, &Check::Valid, session.io.into_inner())
                .await
                .map_err(insecure)?;
            session.io = BufReader::new(Box::new(stream));
            session.capabilities.clear();
        }
        if session.capabilities.is_empty() {
            session.capability().await?;
        }
        Ok(session)
    }

    async fn greeted(&mut self) -> Result<(), Failed> {
        match self.line(ANSWER).await? {
            Line::Status {
                tag: None,
                status: Status::Ok | Status::Preauth,
                code,
                ..
            } => {
                self.note_capabilities(&code);
                Ok(())
            }
            Line::Status { text, .. } => Err(Failed::Said(said(&text))),
            _ => Err(odd().into()),
        }
    }

    /// Whether the server offers something, such as `X-GM-EXT-1`.
    pub(crate) fn can(&self, what: &str) -> bool {
        self.capabilities.contains(what)
    }

    /// Whether it's Gmail, or a Google Workspace account.
    pub(crate) fn is_gmail(&self) -> bool {
        self.can("X-GM-EXT-1")
    }

    async fn capability(&mut self) -> Result<(), Failed> {
        let lines = self.run(&[Part::Text("CAPABILITY")], ANSWER).await?;
        for line in lines {
            if let Line::Data { name, values, .. } = line
                && name == "CAPABILITY"
            {
                self.note_capabilities_from(&values);
            }
        }
        Ok(())
    }

    fn note_capabilities(&mut self, code: &[Value]) {
        if code
            .first()
            .and_then(Value::atom)
            .is_some_and(|atom| atom.eq_ignore_ascii_case("CAPABILITY"))
        {
            self.note_capabilities_from(&code[1..]);
        }
    }

    fn note_capabilities_from(&mut self, values: &[Value]) {
        self.capabilities = values
            .iter()
            .filter_map(Value::atom)
            .map(str::to_ascii_uppercase)
            .collect();
    }

    async fn sign_in(&mut self, username: &str, password: &str) -> Result<(), Failed> {
        let refused = |failed: Failed| match failed {
            Failed::Said(said) => Failed::SignIn(said),
            other => other,
        };
        let lines = if self.can("AUTH=PLAIN") {
            let both = Base64::encode_string(format!("\0{username}\0{password}").as_bytes());
            match self.can("SASL-IR") {
                true => {
                    let command = format!("AUTHENTICATE PLAIN {both}");
                    self.run(&[Part::Text(&command)], ANSWER).await
                }
                false => {
                    let both = format!("{both}\r\n");
                    let parts = [Part::Text("AUTHENTICATE PLAIN"), Part::Answer(&both)];
                    self.run(&parts, ANSWER).await
                }
            }
        } else if self.can("LOGINDISABLED") {
            return Err(Failed::SignIn(format!(
                "{} doesn't offer a way to sign in that Accordion knows.",
                self.host
            )));
        } else {
            let (user, pass) = (astring(username), astring(password));
            let parts = [
                Part::Text("LOGIN "),
                user.part(),
                Part::Text(" "),
                pass.part(),
            ];
            self.run(&parts, ANSWER).await
        }
        .map_err(refused)?;
        // Servers often say what they offer once someone's signed in.
        self.capabilities.clear();
        for line in &lines {
            if let Line::Status {
                tag: Some(_), code, ..
            } = line
            {
                self.note_capabilities(code);
            }
        }
        if self.capabilities.is_empty() {
            self.capability().await?;
        }
        Ok(())
    }

    /// Every folder on the server.
    pub(crate) async fn folders(&mut self) -> Result<Vec<Folder>, Failed> {
        let lines = self.run(&[Part::Text("LIST \"\" \"*\"")], ANSWER).await?;
        let mut folders = Vec::new();
        for line in lines {
            let Line::Data { name, values, .. } = line else {
                continue;
            };
            if name != "LIST" || values.len() < 3 {
                continue;
            }
            let flags = values[0]
                .list()
                .iter()
                .filter_map(Value::atom)
                .map(str::to_ascii_lowercase)
                .collect();
            let delimiter = values[1].text().and_then(|text| text.chars().next());
            let Some(name) = values[2].text() else {
                continue;
            };
            folders.push(Folder {
                name,
                delimiter,
                flags,
            });
        }
        Ok(folders)
    }

    /// Chooses a folder, without changing anything in it.
    pub(crate) async fn open_folder(&mut self, folder: &str) -> Result<Opened, Failed> {
        let name = astring(folder);
        let parts = [Part::Text("EXAMINE "), name.part()];
        let lines = self.run(&parts, ANSWER).await?;
        let mut opened = Opened {
            uid_validity: 0,
            uid_next: None,
            exists: 0,
        };
        for line in &lines {
            match line {
                Line::Data {
                    number: Some(count),
                    name,
                    ..
                } if name == "EXISTS" => {
                    opened.exists = u32::try_from(*count).unwrap_or(u32::MAX);
                }
                Line::Status { code, .. } => {
                    let number = || code.get(1).and_then(Value::number);
                    match code
                        .first()
                        .and_then(Value::atom)
                        .map(str::to_ascii_uppercase)
                    {
                        Some(name) if name == "UIDVALIDITY" => {
                            opened.uid_validity =
                                number().and_then(|n| u32::try_from(n).ok()).unwrap_or(0);
                        }
                        Some(name) if name == "UIDNEXT" => {
                            opened.uid_next = number().and_then(|n| u32::try_from(n).ok());
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Ok(opened)
    }

    /// The UIDs of the open folder's messages from `first` to `last`,
    /// lowest first. Without `last`, to the newest.
    pub(crate) async fn uids(&mut self, first: u32, last: Option<u32>) -> Result<Vec<u32>, Failed> {
        let last_text = last.map_or("*".to_owned(), |last| last.to_string());
        let command = format!("UID SEARCH UID {}:{last_text}", first.max(1));
        let lines = self.run(&[Part::Text(&command)], ANSWER).await?;
        let mut uids: Vec<u32> = lines
            .iter()
            .filter_map(|line| match line {
                Line::Data { name, values, .. } if name == "SEARCH" => Some(values),
                _ => None,
            })
            .flatten()
            .filter_map(Value::number)
            .filter_map(|uid| u32::try_from(uid).ok())
            // `n:*` takes in the newest message even when it's below `n`.
            .filter(|uid| *uid >= first && last.is_none_or(|last| *uid <= last))
            .collect();
        uids.sort_unstable();
        uids.dedup();
        Ok(uids)
    }

    /// What's known of these messages in the open folder, before fetching
    /// them.
    pub(crate) async fn about(&mut self, uids: &[u32]) -> Result<Vec<About>, Failed> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let gmail = match self.is_gmail() {
            true => " X-GM-MSGID X-GM-THRID X-GM-LABELS",
            false => "",
        };
        let command = format!(
            "UID FETCH {} (UID FLAGS INTERNALDATE RFC822.SIZE{gmail} \
             BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])",
            uid_set(uids)
        );
        let lines = self.run(&[Part::Text(&command)], ANSWER).await?;
        let wanted: BTreeSet<u32> = uids.iter().copied().collect();
        let mut found: Vec<About> = lines
            .iter()
            .filter_map(fetched)
            .map(|items| about(&items))
            .filter(|about| wanted.contains(&about.uid))
            .collect();
        found.sort_by_key(|about| about.uid);
        found.dedup_by_key(|about| about.uid);
        Ok(found)
    }

    /// These messages in the open folder, whole, as `(uid, message)`.
    /// They're left unread there.
    pub(crate) async fn messages(
        &mut self,
        uids: &[u32],
        size: u64,
    ) -> Result<Vec<(u32, Vec<u8>)>, Failed> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let command = format!("UID FETCH {} (UID BODY.PEEK[])", uid_set(uids));
        let limit = ANSWER + PER_MEGABYTE * u32::try_from(size >> 20).unwrap_or(u32::MAX);
        let lines = self.run(&[Part::Text(&command)], limit).await?;
        let wanted: BTreeSet<u32> = uids.iter().copied().collect();
        let mut messages = Vec::new();
        for items in lines.iter().filter_map(fetched) {
            let mut uid = None;
            let mut body = None;
            for pair in items.chunks(2) {
                let [name, value] = pair else { continue };
                let Some(name) = name.atom() else { continue };
                let name = name.to_ascii_uppercase();
                if name == "UID" {
                    uid = value.number().and_then(|n| u32::try_from(n).ok());
                } else if name == "BODY[]"
                    && let Value::Text(bytes) = value
                {
                    body = Some(bytes.clone());
                }
            }
            if let (Some(uid), Some(body)) = (uid, body)
                && wanted.contains(&uid)
            {
                messages.push((uid, body));
            }
        }
        Ok(messages)
    }

    /// Adds a message to a folder, read.
    pub(crate) async fn append(&mut self, folder: &str, message: &[u8]) -> Result<(), Failed> {
        let name = astring(folder);
        let size = format!(" (\\Seen) {{{}}}\r\n", message.len());
        let parts = [
            Part::Text("APPEND "),
            name.part(),
            Part::Text(&size),
            Part::Literal(message),
        ];
        self.run(&parts, ANSWER + PER_MEGABYTE * 64).await?;
        Ok(())
    }

    /// Leaves politely. What was done stays done, whatever it says.
    pub(crate) async fn close(mut self) {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            self.run(&[Part::Text("LOGOUT")], ANSWER),
        )
        .await;
    }

    /// Sends a command, and returns everything the server said until it
    /// finished. Fails when it says no.
    async fn run(&mut self, parts: &[Part<'_>], limit: Duration) -> Result<Vec<Line>, Failed> {
        self.tag += 1;
        let tag = format!("a{}", self.tag);
        let mut lines = Vec::new();
        within(ANSWER, self.io.write_all(format!("{tag} ").as_bytes())).await?;
        for part in parts {
            match part {
                Part::Text(text) => {
                    within(ANSWER, self.io.write_all(text.as_bytes())).await?;
                }
                // Each waits for the server to say go on.
                Part::Literal(bytes) | Part::Quoted(bytes) => {
                    if let Part::Quoted(bytes) = part {
                        let size = format!("{{{}}}\r\n", bytes.len());
                        within(ANSWER, self.io.write_all(size.as_bytes())).await?;
                    }
                    self.go_on(&tag, &mut lines).await?;
                    within(limit, self.io.write_all(bytes)).await?;
                }
                Part::Answer(text) => {
                    within(ANSWER, self.io.write_all(b"\r\n")).await?;
                    self.go_on(&tag, &mut lines).await?;
                    within(ANSWER, self.io.write_all(text.as_bytes())).await?;
                    return self.finish(&tag, lines, limit).await;
                }
            }
        }
        within(ANSWER, async {
            self.io.write_all(b"\r\n").await?;
            self.io.flush().await
        })
        .await?;
        self.finish(&tag, lines, limit).await
    }

    /// Waits for the server to say go on, keeping what it says meanwhile.
    async fn go_on(&mut self, tag: &str, lines: &mut Vec<Line>) -> Result<(), Failed> {
        within(ANSWER, self.io.flush()).await?;
        loop {
            match self.line(ANSWER).await? {
                Line::Continue => return Ok(()),
                Line::Status {
                    tag: Some(said_tag),
                    text,
                    ..
                } if said_tag == tag => return Err(Failed::Said(said(&text))),
                line => lines.push(line),
            }
        }
    }

    async fn finish(
        &mut self,
        tag: &str,
        mut lines: Vec<Line>,
        limit: Duration,
    ) -> Result<Vec<Line>, Failed> {
        loop {
            let line = self.line(limit).await?;
            match &line {
                Line::Status {
                    tag: Some(said_tag),
                    status,
                    text,
                    ..
                } if said_tag == tag => {
                    return match status {
                        Status::Ok => {
                            lines.push(line);
                            Ok(lines)
                        }
                        _ => Err(Failed::Said(said(text))),
                    };
                }
                Line::Status {
                    tag: None,
                    status: Status::Bye,
                    text,
                    ..
                } => return Err(Failed::Broken(io::Error::other(said(text)))),
                _ => lines.push(line),
            }
        }
    }

    async fn line(&mut self, limit: Duration) -> Result<Line, Failed> {
        let raw = within(limit, read_answer(&mut self.io)).await?;
        parse_line(&raw).ok_or_else(|| odd().into())
    }
}

/// A piece of a command.
enum Part<'a> {
    Text(&'a str),
    /// Bytes sent once the server says go on, after their size was sent.
    Literal(&'a [u8]),
    /// A string that can't go in quotes: its size, then itself once the
    /// server says go on.
    Quoted(&'a [u8]),
    /// The end of a command, then this, once the server says go on, such
    /// as a password asked for after AUTHENTICATE.
    Answer(&'a str),
}

/// A string as a command has it: quoted, or sent by itself when it has
/// characters quotes can't hold.
enum AString {
    Quoted(String),
    Literal(Vec<u8>),
}

impl AString {
    fn part(&self) -> Part<'_> {
        match self {
            Self::Quoted(text) => Part::Text(text),
            Self::Literal(bytes) => Part::Quoted(bytes),
        }
    }
}

fn astring(text: &str) -> AString {
    let plain = text.bytes().all(|byte| (0x20..0x7f).contains(&byte));
    match plain {
        true => AString::Quoted(format!(
            "\"{}\"",
            text.replace('\\', "\\\\").replace('"', "\\\"")
        )),
        false => AString::Literal(text.as_bytes().to_vec()),
    }
}

/// Reads one answer, with the literals in it.
async fn read_answer(io: &mut BufReader<Box<dyn Connection>>) -> io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    loop {
        let start = raw.len();
        let read = (&mut *io)
            .take(MAX_LINE)
            .read_until(b'\n', &mut raw)
            .await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if raw.last() != Some(&b'\n') {
            return Err(odd());
        }
        let Some(size) = literal_at_end(&raw[start..]) else {
            return Ok(raw);
        };
        if size > MAX_LITERAL || raw.len() + size > MAX_ANSWER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the answer is too large",
            ));
        }
        let at = raw.len();
        raw.resize(at + size, 0);
        io.read_exact(&mut raw[at..]).await?;
    }
}

/// The size of the literal a line ends with, as in `BODY[] {1234}`.
fn literal_at_end(line: &[u8]) -> Option<usize> {
    let line = line.strip_suffix(b"\n")?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let line = line.strip_suffix(b"}")?;
    let open = line.iter().rposition(|byte| *byte == b'{')?;
    let digits = &line[open + 1..];
    let digits = digits.strip_suffix(b"+").unwrap_or(digits);
    if digits.is_empty() || digits.len() > 12 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn odd() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "the answer isn't IMAP")
}

/// What a server said, as people are shown it.
fn said(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_SAID)
        .collect()
}

fn parse_line(raw: &[u8]) -> Option<Line> {
    let mut at = Cursor { bytes: raw, at: 0 };
    if raw.starts_with(b"+") {
        return Some(Line::Continue);
    }
    let tag = match at.atom()? {
        star if star == "*" => None,
        tag => Some(tag),
    };
    at.space();
    let first = at.atom()?;
    let (number, name) = match first.parse::<u64>() {
        Ok(number) => {
            at.space();
            (Some(number), at.atom()?.to_ascii_uppercase())
        }
        Err(_) => (None, first.to_ascii_uppercase()),
    };
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return None;
    }
    let status = match name.as_str() {
        "OK" => Some(Status::Ok),
        "NO" => Some(Status::No),
        "BAD" => Some(Status::Bad),
        "BYE" => Some(Status::Bye),
        "PREAUTH" => Some(Status::Preauth),
        _ => None,
    };
    if let Some(status) = status
        && number.is_none()
    {
        at.space();
        let mut code = Vec::new();
        if at.peek() == Some(b'[') {
            at.at += 1;
            loop {
                at.space();
                match at.peek()? {
                    b']' => {
                        at.at += 1;
                        break;
                    }
                    b'\r' | b'\n' => return None,
                    _ => code.push(at.value(true)?),
                }
            }
        }
        let text = String::from_utf8_lossy(&raw[at.at..]).trim().to_owned();
        return Some(Line::Status {
            tag,
            status,
            code,
            text,
        });
    }
    tag.is_none().then_some(())?;
    let mut values = Vec::new();
    loop {
        at.space();
        match at.peek() {
            None | Some(b'\r' | b'\n') => break,
            Some(_) => values.push(at.value(false)?),
        }
    }
    Some(Line::Data {
        number,
        name,
        values,
    })
}

/// Reads the pieces of an answer.
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn space(&mut self) {
        while self.peek() == Some(b' ') {
            self.at += 1;
        }
    }

    /// An atom, up to a space or the end of the line.
    fn atom(&mut self) -> Option<String> {
        let start = self.at;
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\r' | b'\n') {
                break;
            }
            self.at += 1;
        }
        (self.at > start).then(|| String::from_utf8_lossy(&self.bytes[start..self.at]).into_owned())
    }

    fn value(&mut self, in_code: bool) -> Option<Value> {
        match self.peek()? {
            b'(' => {
                self.at += 1;
                let mut values = Vec::new();
                loop {
                    self.space();
                    match self.peek()? {
                        b')' => {
                            self.at += 1;
                            return Some(Value::List(values));
                        }
                        b'\r' | b'\n' => return None,
                        _ => values.push(self.value(in_code)?),
                    }
                }
            }
            b'"' => {
                self.at += 1;
                let mut text = Vec::new();
                loop {
                    match self.peek()? {
                        b'"' => {
                            self.at += 1;
                            return Some(Value::Text(text));
                        }
                        b'\\' => {
                            self.at += 1;
                            text.push(self.peek()?);
                            self.at += 1;
                        }
                        b'\r' | b'\n' => return None,
                        byte => {
                            text.push(byte);
                            self.at += 1;
                        }
                    }
                }
            }
            b'{' => {
                let close = self.bytes[self.at..]
                    .iter()
                    .position(|byte| *byte == b'}')?;
                let digits = &self.bytes[self.at + 1..self.at + close];
                let digits = digits.strip_suffix(b"+").unwrap_or(digits);
                let size: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
                self.at += close + 1;
                if self.bytes.get(self.at..self.at + 2)? != b"\r\n" {
                    return None;
                }
                self.at += 2;
                let text = self.bytes.get(self.at..self.at + size)?.to_vec();
                self.at += size;
                Some(Value::Text(text))
            }
            _ => {
                let start = self.at;
                let mut depth = 0usize;
                while let Some(byte) = self.peek() {
                    match byte {
                        b'\r' | b'\n' => break,
                        b'[' => depth += 1,
                        b']' if depth == 0 && in_code => break,
                        b']' => depth = depth.saturating_sub(1),
                        b' ' | b'(' | b')' if depth == 0 => break,
                        _ => {}
                    }
                    self.at += 1;
                }
                if self.at == start {
                    return None;
                }
                let atom = String::from_utf8_lossy(&self.bytes[start..self.at]).into_owned();
                Some(match atom.eq_ignore_ascii_case("NIL") {
                    true => Value::Nil,
                    false => Value::Atom(atom),
                })
            }
        }
    }
}

/// The items of a FETCH answer.
fn fetched(line: &Line) -> Option<Vec<Value>> {
    match line {
        Line::Data { name, values, .. } if name == "FETCH" => Some(values.first()?.list().to_vec()),
        _ => None,
    }
}

fn about(items: &[Value]) -> About {
    let mut about = About::default();
    let mut gmail = Gmail::default();
    let mut is_gmail = false;
    for pair in items.chunks(2) {
        let [name, value] = pair else { continue };
        let Some(name) = name.atom() else { continue };
        let name = name.to_ascii_uppercase();
        match name.as_str() {
            "UID" => {
                about.uid = value
                    .number()
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(0)
            }
            "FLAGS" => {
                about.flags = value
                    .list()
                    .iter()
                    .filter_map(Value::atom)
                    .map(str::to_ascii_lowercase)
                    .collect();
            }
            "INTERNALDATE" => about.received = value.text().and_then(|text| internal_date(&text)),
            "RFC822.SIZE" => about.size = value.number().unwrap_or(0),
            "X-GM-MSGID" => {
                is_gmail = true;
                gmail.id = value.text().unwrap_or_default();
            }
            "X-GM-THRID" => gmail.thread = value.text().unwrap_or_default(),
            "X-GM-LABELS" => {
                gmail.labels = value
                    .list()
                    .iter()
                    .filter_map(Value::text)
                    .map(|label| decode_utf7(&label))
                    .collect();
            }
            _ if name.starts_with("BODY[HEADER.FIELDS") => {
                if let Value::Text(bytes) = value {
                    about.message_id = message_id(bytes);
                }
            }
            _ => {}
        }
    }
    if is_gmail && !gmail.id.is_empty() {
        about.gmail = Some(gmail);
    }
    about
}

/// A Message-ID header's value, without its angle brackets.
pub(crate) fn message_id(header: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(header);
    let (_, value) = text.split_once(':')?;
    let value: String = value.split_whitespace().collect();
    let value = value
        .strip_prefix('<')
        .and_then(|value| value.split_once('>'))
        .map_or(value.as_str(), |(inside, _)| inside);
    (!value.is_empty() && value.len() <= 998).then(|| value.to_owned())
}

/// UIDs as IMAP writes a set of them, with runs as ranges, such as
/// `1:4,7`.
fn uid_set(uids: &[u32]) -> String {
    let mut sorted = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts: Vec<String> = Vec::new();
    let mut run: Option<(u32, u32)> = None;
    for uid in sorted {
        run = match run {
            Some((first, last)) if uid == last + 1 => Some((first, uid)),
            Some(done) => {
                parts.push(range(done));
                Some((uid, uid))
            }
            None => Some((uid, uid)),
        };
    }
    parts.extend(run.map(range));
    parts.join(",")
}

fn range((first, last): (u32, u32)) -> String {
    match first == last {
        true => first.to_string(),
        false => format!("{first}:{last}"),
    }
}

/// An INTERNALDATE such as `17-Jul-1996 02:44:25 -0700`, in seconds since
/// 1970.
fn internal_date(text: &str) -> Option<i64> {
    let mut parts = text.split_whitespace();
    let (date, time, zone) = (parts.next()?, parts.next()?, parts.next()?);
    let mut date = date.split('-');
    let day: i64 = date.next()?.parse().ok()?;
    let month = date.next()?.to_ascii_lowercase();
    let month = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ]
    .iter()
    .position(|name| *name == month)? as i64
        + 1;
    let year: i64 = date.next()?.parse().ok()?;
    let mut time = time.split(':');
    let (hour, minute, second): (i64, i64, i64) = (
        time.next()?.parse().ok()?,
        time.next()?.parse().ok()?,
        time.next()?.parse().ok()?,
    );
    let sign = match zone.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let zone: i64 = zone.get(1..)?.parse().ok()?;
    let offset = sign * ((zone / 100) * 3600 + (zone % 100) * 60);
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

/// Days since 1970 for a date in the Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + of_era_days - 719_468
}

/// A folder or label name in IMAP's modified UTF-7 (RFC 3501, 5.1.3), such
/// as `Entw&APw-rfe`, as text.
pub(crate) fn decode_utf7(name: &str) -> String {
    let mut out = String::new();
    let mut rest = name;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('-') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let encoded = &after[..end];
        if encoded.is_empty() {
            out.push('&');
        } else {
            match decode_utf16_base64(encoded) {
                Some(text) => out.push_str(&text),
                None => out.push_str(&rest[start..start + end + 2]),
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn decode_utf16_base64(encoded: &str) -> Option<String> {
    let mut standard = encoded.replace(',', "/");
    while !standard.len().is_multiple_of(4) {
        standard.push('=');
    }
    let bytes = Base64::decode_vec(&standard).ok()?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect();
    String::from_utf16(&units).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_answers() {
        assert_eq!(
            parse_line(b"* OK [UIDVALIDITY 3857529045] UIDs valid\r\n"),
            Some(Line::Status {
                tag: None,
                status: Status::Ok,
                code: vec![
                    Value::Atom("UIDVALIDITY".into()),
                    Value::Atom("3857529045".into())
                ],
                text: "UIDs valid".into(),
            })
        );
        assert_eq!(
            parse_line(b"a2 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n"),
            Some(Line::Status {
                tag: Some("a2".into()),
                status: Status::No,
                code: vec![Value::Atom("AUTHENTICATIONFAILED".into())],
                text: "Invalid credentials".into(),
            })
        );
        assert_eq!(
            parse_line(b"* LIST (\\HasNoChildren \\Sent) \"/\" \"[Gmail]/Sent Mail\"\r\n"),
            Some(Line::Data {
                number: None,
                name: "LIST".into(),
                values: vec![
                    Value::List(vec![
                        Value::Atom("\\HasNoChildren".into()),
                        Value::Atom("\\Sent".into())
                    ]),
                    Value::Text(b"/".to_vec()),
                    Value::Text(b"[Gmail]/Sent Mail".to_vec()),
                ],
            })
        );
        assert_eq!(parse_line(b"+ go ahead\r\n"), Some(Line::Continue));
        assert_eq!(parse_line(b"* (\r\n"), None);
    }

    #[test]
    fn reads_what_a_fetch_says() {
        let raw = b"* 12 FETCH (UID 345 FLAGS (\\Seen \\Flagged) INTERNALDATE \
            \"17-Jul-1996 02:44:25 -0700\" RFC822.SIZE 4286 X-GM-MSGID 1781234567890123456 \
            X-GM-THRID 1781234567890000000 X-GM-LABELS (\\Inbox \"Work/Invoices\" \
            \"Entw&APw-rfe\") BODY[HEADER.FIELDS (MESSAGE-ID)] {33}\r\n\
            Message-ID:\r\n <abc@example.com>\r\n)\r\n";
        let line = parse_line(raw).expect("it's IMAP");
        let items = fetched(&line).expect("it's a fetch");
        let about = about(&items);
        assert_eq!(about.uid, 345);
        assert!(about.has("\\seen") && about.has("\\flagged"));
        assert_eq!(about.received, Some(837_596_665));
        assert_eq!(about.size, 4286);
        assert_eq!(about.message_id.as_deref(), Some("abc@example.com"));
        let gmail = about.gmail.expect("it's Gmail");
        assert_eq!(gmail.id, "1781234567890123456");
        assert_eq!(gmail.labels, ["\\Inbox", "Work/Invoices", "Entwürfe"]);
    }

    #[test]
    fn finds_literals() {
        assert_eq!(literal_at_end(b"* 1 FETCH (BODY[] {12}\r\n"), Some(12));
        assert_eq!(literal_at_end(b"A APPEND x {3+}\r\n"), Some(3));
        assert_eq!(literal_at_end(b"* OK done\r\n"), None);
        assert_eq!(literal_at_end(b"* OK {x}\r\n"), None);
    }

    #[test]
    fn writes_uid_sets() {
        assert_eq!(uid_set(&[7, 1, 2, 3, 4, 9, 10]), "1:4,7,9:10");
        assert_eq!(uid_set(&[5]), "5");
    }

    #[test]
    fn decodes_folder_names() {
        assert_eq!(decode_utf7("Entw&APw-rfe"), "Entwürfe");
        assert_eq!(decode_utf7("Tom &- Jerry"), "Tom & Jerry");
        assert_eq!(decode_utf7("&ZeVnLIqe-"), "日本語");
        assert_eq!(decode_utf7("INBOX"), "INBOX");
        let folder = Folder {
            name: "Work.Invoices".into(),
            delimiter: Some('.'),
            flags: Vec::new(),
        };
        assert_eq!(folder.shown(), "Work/Invoices");
    }

    #[test]
    fn quotes_only_what_quotes_can_hold() {
        assert!(matches!(astring("a\"b\\c"), AString::Quoted(text) if text == r#""a\"b\\c""#));
        assert!(matches!(astring("pässword"), AString::Literal(_)));
    }

    #[test]
    fn reads_message_ids() {
        assert_eq!(
            message_id(b"Message-Id: <x.y@z>\r\n\r\n").as_deref(),
            Some("x.y@z")
        );
        assert_eq!(message_id(b"\r\n"), None);
    }
}
