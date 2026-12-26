//! The receiver: takes mail from another mail server (decision 44). It runs
//! in the sandbox as `mail-receive`, one for each connection, since it reads
//! whatever the internet sends. It reaches nothing but the server, through
//! the socket on its standard input ([`crate::frames`]).
//!
//! It speaks SMTP, reads each message whole, and checks where it comes from
//! with SPF, DKIM, and DMARC, asking the server for every lookup. Then the
//! server keeps the message, and only after that does the other server hear
//! that it's taken.
//!
//! A message ends only at a line holding a dot after a CRLF, so a lone LF
//! can't end one message and start another the other server never meant to
//! send (SMTP smuggling).
//!
//! It also takes mail apps' messages to send, on ports 465 and 587
//! ([`crate::submission`]). Then the app signs in first with a mail app
//! password, the server says where each address is, and nothing is checked
//! for where it comes from, since the server sends it.

use std::cell::{Cell, RefCell};
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use base64ct::{Base64, Encoding};
use mail_auth::dkim::DomainKey;
use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::dmarc::{DmarcRecord, Policy};
use mail_auth::dns::TxtRecordParser;
use mail_auth::hickory_resolver::config::{ResolverConfig, ResolverOpts};
use mail_auth::hickory_resolver::proto::op::ResponseCode;
use mail_auth::spf::SpfRecord;
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{
    AuthenticatedMessage, AuthenticationResults, DkimResult, DmarcResult, DnsCache, DnsError,
    DnssecStatus, Error as AuthError, MessageAuthenticator, Mx, Negative, Parameters, RecordSet,
    ResolverCache, SpfResult, TxtRecord,
};

use crate::frames::{Answer, Ask, Checks, Envelope, FromReceiver, Hello, ToReceiver, Verdict};

/// The command the server's program answers in the sandbox.
pub const COMMAND: &str = "mail-receive";

/// The longest command line, which SMTP sets at 512 bytes. Some servers
/// send longer ones, with many parameters.
const MAX_COMMAND: usize = 4096;

/// How many addresses one message can be for.
const MAX_RECIPIENTS: usize = 100;

/// How many commands one connection can send, and how many mistakes it can
/// make, before it's hung up on.
const MAX_COMMANDS: u32 = 1000;
const MAX_MISTAKES: u32 = 10;

/// How much the other server can send while the receiver waits for the
/// server to answer.
const MAX_WAITING: usize = 1024 * 1024;

/// How many lookups checking one message can take. SPF allows 10 that lead
/// to more lookups, and each can need a few.
const MAX_LOOKUPS: u32 = 100;

/// How much of a long line the receiver holds before passing it on.
const CHUNK: usize = 64 * 1024;

/// Takes mail on its standard input, until the other server or the server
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
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("{COMMAND}: {err}");
            return 2;
        }
    };
    match Session::new(stream).and_then(|session| session.run(&runtime)) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("{COMMAND}: {err}");
            1
        }
    }
}

/// The socket to the server, and what the other mail server sent that
/// hasn't been read yet.
struct Channel {
    stream: UnixStream,
    input: Vec<u8>,
    /// Whether the other server hung up.
    closed: bool,
}

impl Channel {
    fn frame(&mut self) -> io::Result<ToReceiver> {
        Ok(ToReceiver::read(&mut self.stream)?.unwrap_or(ToReceiver::Closed))
    }

    /// Reads more of what the other server sent. Returns false once it has
    /// hung up.
    fn fill(&mut self) -> io::Result<bool> {
        if self.closed {
            return Ok(false);
        }
        match self.frame()? {
            ToReceiver::Data(bytes) => {
                self.input.extend_from_slice(&bytes);
                Ok(true)
            }
            ToReceiver::Closed => {
                self.closed = true;
                Ok(false)
            }
            other => Err(io::Error::other(format!("unexpected {other:?}"))),
        }
    }

    fn send(&mut self, text: &str) -> io::Result<()> {
        FromReceiver::Send(text.as_bytes().to_vec()).write(&mut self.stream)
    }

    fn reply(&mut self, code: u16, text: &str) -> io::Result<()> {
        self.send(&format!("{code} {text}\r\n"))
    }

    /// Asks the server, keeping whatever the other server sends meanwhile.
    fn ask(&mut self, ask: Ask) -> io::Result<Answer> {
        FromReceiver::Ask(ask).write(&mut self.stream)?;
        loop {
            match self.frame()? {
                ToReceiver::Answer(answer) => return Ok(answer),
                ToReceiver::Data(bytes) if self.input.len() + bytes.len() <= MAX_WAITING => {
                    self.input.extend_from_slice(&bytes);
                }
                ToReceiver::Data(_) => return Err(io::Error::other("too much sent while waiting")),
                ToReceiver::Closed => self.closed = true,
                other => return Err(io::Error::other(format!("unexpected {other:?}"))),
            }
        }
    }

    /// The next command line, without its line ending, or `None` once the
    /// other server has hung up. A line that's too long comes back as
    /// `Some(None)`, and is skipped.
    fn command(&mut self) -> io::Result<Option<Option<Vec<u8>>>> {
        let mut skipping = false;
        loop {
            if let Some(end) = self.input.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.input.drain(..=end).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some((!skipping).then_some(line)));
            }
            if self.input.len() > MAX_COMMAND {
                self.input.clear();
                skipping = true;
            }
            if !self.fill()? {
                return Ok(None);
            }
        }
    }

    /// The message after DATA, without the dots added at the start of
    /// lines, or `None` once the other server has hung up. One larger than
    /// `limit` is read to its end and comes back empty, with `true`.
    fn message(&mut self, limit: u64) -> io::Result<Option<(Vec<u8>, bool)>> {
        let mut message = Vec::new();
        let mut size: u64 = 0;
        let mut add = |message: &mut Vec<u8>, part: &[u8]| {
            size += part.len() as u64;
            if size <= limit {
                message.extend_from_slice(part);
            }
        };
        let mut mid_line = false;
        loop {
            match self.input.windows(2).position(|pair| pair == b"\r\n") {
                Some(end) => {
                    let mut line = &self.input[..end];
                    if !mid_line {
                        if line == b"." {
                            self.input.drain(..end + 2);
                            let too_large = size > limit;
                            if too_large {
                                message.clear();
                            }
                            return Ok(Some((message, too_large)));
                        }
                        if line.first() == Some(&b'.') {
                            line = &line[1..];
                        }
                    }
                    add(&mut message, line);
                    add(&mut message, b"\r\n");
                    self.input.drain(..end + 2);
                    mid_line = false;
                }
                // A long line: what's there goes in, but the last byte,
                // which may start its line ending.
                None if self.input.len() > CHUNK => {
                    let take = self.input.len() - 1;
                    let mut part = &self.input[..take];
                    if !mid_line && part.first() == Some(&b'.') {
                        part = &part[1..];
                    }
                    add(&mut message, part);
                    self.input.drain(..take);
                    mid_line = true;
                }
                None => {
                    if !self.fill()? {
                        return Ok(None);
                    }
                }
            }
        }
    }
}

/// One connection.
struct Session {
    channel: RefCell<Channel>,
    hello: Hello,
    /// The name the other server gave, once it has.
    helo: Option<String>,
    /// The TLS version, once encrypted.
    encrypted: Option<String>,
    /// Whether a mail app has signed in.
    signed: bool,
    mail: Option<Mail>,
    commands: u32,
    mistakes: u32,
}

/// The message being sent.
struct Mail {
    from: String,
    recipients: Vec<String>,
}

/// What happens next.
enum Next {
    Go,
    Stop,
}

impl Session {
    fn new(stream: UnixStream) -> io::Result<Self> {
        let mut channel = Channel {
            stream,
            input: Vec::new(),
            closed: false,
        };
        let hello = match channel.frame()? {
            ToReceiver::Hello(hello) => hello,
            other => return Err(io::Error::other(format!("expected hello, got {other:?}"))),
        };
        Ok(Self {
            channel: RefCell::new(channel),
            encrypted: hello.encrypted.clone(),
            hello,
            helo: None,
            signed: false,
            mail: None,
            commands: 0,
            mistakes: 0,
        })
    }

    fn channel(&self) -> std::cell::RefMut<'_, Channel> {
        self.channel.borrow_mut()
    }

    fn reply(&self, code: u16, text: &str) -> io::Result<()> {
        self.channel().reply(code, text)
    }

    fn run(mut self, runtime: &tokio::runtime::Runtime) -> io::Result<()> {
        let host = self.hello.host.clone();
        self.reply(220, &format!("{host} ESMTP"))?;
        loop {
            let line = self.channel().command()?;
            let line = match line {
                None => return Ok(()),
                Some(None) => {
                    self.reply(500, "5.5.2 Line too long")?;
                    if self.mistake()? {
                        return Ok(());
                    }
                    continue;
                }
                Some(Some(line)) => line,
            };
            self.commands += 1;
            if self.commands > MAX_COMMANDS {
                self.reply(421, &format!("4.7.0 {host} Too many commands"))?;
                return Ok(());
            }
            match self.command(&line, runtime)? {
                Next::Go => {}
                Next::Stop => return Ok(()),
            }
        }
    }

    /// Counts a mistake. Returns true when there have been too many, after
    /// saying so.
    fn mistake(&mut self) -> io::Result<bool> {
        self.mistakes += 1;
        if self.mistakes < MAX_MISTAKES {
            return Ok(false);
        }
        let host = self.hello.host.clone();
        self.reply(421, &format!("4.7.0 {host} Too many errors"))?;
        Ok(true)
    }

    fn wrong(&mut self, code: u16, text: &str) -> io::Result<Next> {
        self.reply(code, text)?;
        Ok(match self.mistake()? {
            true => Next::Stop,
            false => Next::Go,
        })
    }

    fn command(&mut self, line: &[u8], runtime: &tokio::runtime::Runtime) -> io::Result<Next> {
        let Ok(line) = std::str::from_utf8(line) else {
            return self.wrong(500, "5.5.2 Commands are text");
        };
        let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
        let rest = rest.trim();
        match verb.to_ascii_uppercase().as_str() {
            "EHLO" | "HELO" => self.greet(verb, rest),
            "STARTTLS" => self.start_tls(rest),
            "AUTH" if self.hello.submission => self.auth(rest),
            "MAIL" => self.mail_from(rest),
            "RCPT" => self.rcpt_to(rest),
            "DATA" => self.data(rest, runtime),
            "RSET" => {
                self.mail = None;
                self.reply(250, "2.0.0 OK")?;
                Ok(Next::Go)
            }
            "NOOP" => {
                self.reply(250, "2.0.0 OK")?;
                Ok(Next::Go)
            }
            "QUIT" => {
                self.reply(221, "2.0.0 Bye")?;
                Ok(Next::Stop)
            }
            "VRFY" => {
                self.reply(
                    252,
                    "2.5.0 Send the message, and it'll be delivered if it can be",
                )?;
                Ok(Next::Go)
            }
            "HELP" => {
                self.reply(214, "2.0.0 See RFC 5321")?;
                Ok(Next::Go)
            }
            // Web browsers tricked into talking to port 25.
            "GET" | "POST" | "PUT" | "HEAD" | "CONNECT" => {
                self.reply(421, "4.7.0 This is a mail server")?;
                Ok(Next::Stop)
            }
            "BDAT" | "AUTH" | "EXPN" | "ETRN" | "TURN" => self.wrong(502, "5.5.1 Not here"),
            _ => self.wrong(500, "5.5.2 Unknown command"),
        }
    }

    fn greet(&mut self, verb: &str, name: &str) -> io::Result<Next> {
        let Some(name) = plain_name(name) else {
            return self.wrong(501, "5.5.4 Say what your name is");
        };
        self.mail = None;
        self.helo = Some(name.clone());
        let host = &self.hello.host;
        if verb.eq_ignore_ascii_case("HELO") {
            self.reply(250, host)?;
            return Ok(Next::Go);
        }
        let mut lines = vec![
            format!("{host} Hello {name}"),
            "PIPELINING".to_owned(),
            format!("SIZE {}", self.hello.size),
            "8BITMIME".to_owned(),
            "ENHANCEDSTATUSCODES".to_owned(),
            "SMTPUTF8".to_owned(),
        ];
        if self.hello.encrypt && self.encrypted.is_none() {
            lines.push("STARTTLS".to_owned());
        }
        if self.hello.submission && self.can_sign_in() && !self.signed {
            lines.push("AUTH PLAIN LOGIN".to_owned());
        }
        let last = lines.len() - 1;
        let text: String = lines
            .iter()
            .enumerate()
            .map(|(at, line)| match at == last {
                true => format!("250 {line}\r\n"),
                false => format!("250-{line}\r\n"),
            })
            .collect();
        self.channel().send(&text)?;
        Ok(Next::Go)
    }

    fn start_tls(&mut self, rest: &str) -> io::Result<Next> {
        if !rest.is_empty() {
            return self.wrong(501, "5.5.4 STARTTLS takes nothing after it");
        }
        if !self.hello.encrypt || self.encrypted.is_some() {
            return self.wrong(503, "5.5.1 Encryption isn't available");
        }
        // Anything sent after STARTTLS, before encryption, could be someone
        // in between adding commands, so it's never read.
        if !self.channel().input.is_empty() {
            self.reply(421, "4.7.0 Commands came after STARTTLS")?;
            return Ok(Next::Stop);
        }
        let mut channel = self.channel();
        FromReceiver::Encrypt(b"220 2.0.0 Ready to start TLS\r\n".to_vec())
            .write(&mut channel.stream)?;
        match channel.frame()? {
            ToReceiver::Encrypted(Some(version)) => {
                drop(channel);
                // The other server starts again, as if it had just
                // connected.
                self.encrypted = Some(version);
                self.helo = None;
                self.signed = false;
                self.mail = None;
                Ok(Next::Go)
            }
            ToReceiver::Encrypted(None) | ToReceiver::Closed => Ok(Next::Stop),
            // Sent before encryption started, after STARTTLS.
            _ => Ok(Next::Stop),
        }
    }

    fn mail_from(&mut self, rest: &str) -> io::Result<Next> {
        if self.helo.is_none() {
            return self.wrong(503, "5.5.1 Say EHLO first");
        }
        if self.mail.is_some() {
            return self.wrong(503, "5.5.1 A message is already started");
        }
        if self.hello.submission && !self.signed {
            return self.wrong(530, "5.7.0 Sign in first");
        }
        let Some((path, params)) = path_after(rest, "FROM:") else {
            return self.wrong(501, "5.5.4 Use MAIL FROM:<address>");
        };
        let from = match path.as_str() {
            "" => String::new(),
            path => match plain_address(path) {
                Some(address) => address,
                None => return self.wrong(553, "5.1.7 That isn't an address"),
            },
        };
        for param in params.split_whitespace() {
            let (key, value) = param.split_once('=').unwrap_or((param, ""));
            match key.to_ascii_uppercase().as_str() {
                "SIZE" => {
                    let Ok(size) = value.parse::<u64>() else {
                        return self.wrong(501, "5.5.4 SIZE takes a number");
                    };
                    if size > self.hello.size {
                        self.reply(552, "5.3.4 That message is too large")?;
                        return Ok(Next::Go);
                    }
                }
                "BODY" | "SMTPUTF8" | "AUTH" => {}
                _ => return self.wrong(555, "5.5.4 Unknown parameter"),
            }
        }
        self.mail = Some(Mail {
            from,
            recipients: Vec::new(),
        });
        self.reply(250, "2.1.0 OK")?;
        Ok(Next::Go)
    }

    fn rcpt_to(&mut self, rest: &str) -> io::Result<Next> {
        let Some(mail) = &self.mail else {
            return self.wrong(503, "5.5.1 Send MAIL FROM first");
        };
        if mail.recipients.len() >= MAX_RECIPIENTS {
            self.reply(452, "4.5.3 Too many recipients")?;
            return Ok(Next::Go);
        }
        let Some((path, _)) = path_after(rest, "TO:") else {
            return self.wrong(501, "5.5.4 Use RCPT TO:<address>");
        };
        let Some(address) = plain_address(&path) else {
            return self.wrong(553, "5.1.3 That isn't an address");
        };
        if mail.recipients.contains(&address) {
            self.reply(250, "2.1.5 OK")?;
            return Ok(Next::Go);
        }
        let answer = self.channel().ask(Ask::Recipient {
            address: address.clone(),
            size: None,
        })?;
        let (code, text) = match answer {
            Answer::Reply { code, text } => (code, text),
            _ => (451, "4.3.0 Try again later".to_owned()),
        };
        if code == 250
            && let Some(mail) = &mut self.mail
        {
            mail.recipients.push(address);
        }
        self.reply(code, &text)?;
        Ok(Next::Go)
    }

    fn data(&mut self, rest: &str, runtime: &tokio::runtime::Runtime) -> io::Result<Next> {
        if !rest.is_empty() {
            return self.wrong(501, "5.5.4 DATA takes nothing after it");
        }
        let Some(mail) = self.mail.take() else {
            return self.wrong(503, "5.5.1 Send MAIL FROM first");
        };
        if mail.recipients.is_empty() {
            return self.wrong(554, "5.5.1 No addresses here to send it to");
        }
        self.reply(
            354,
            "Send the message, and end it with a line holding only a dot",
        )?;
        let limit = self.hello.size;
        let Some((message, too_large)) = self.channel().message(limit)? else {
            return Ok(Next::Stop);
        };
        if too_large {
            self.reply(552, "5.3.4 That message is too large")?;
            return Ok(Next::Go);
        }
        let helo = self.helo.clone().unwrap_or_default();
        // A mail app's message is the person's own, which the server sends.
        let envelope = match self.hello.submission {
            true => Envelope {
                helo,
                mail_from: mail.from,
                recipients: mail.recipients,
                encrypted: self.encrypted.clone(),
                checks: Checks::default(),
                words: Vec::new(),
            },
            false => {
                let checks = {
                    let lookups = Lookups {
                        channel: &self.channel,
                        asked: Cell::new(0),
                        names: &self.hello.names,
                    };
                    runtime.block_on(check(
                        &lookups,
                        &message,
                        self.hello.client,
                        &helo,
                        &self.hello.host,
                        &mail.from,
                    ))
                };
                Envelope {
                    helo,
                    mail_from: mail.from,
                    recipients: mail.recipients,
                    encrypted: self.encrypted.clone(),
                    checks,
                    words: crate::spam::words(&message),
                }
            }
        };
        let mut channel = self.channel();
        FromReceiver::Deliver(envelope, message).write(&mut channel.stream)?;
        let answer = loop {
            match channel.frame()? {
                ToReceiver::Answer(answer) => break answer,
                ToReceiver::Data(bytes) if channel.input.len() + bytes.len() <= MAX_WAITING => {
                    channel.input.extend_from_slice(&bytes);
                }
                ToReceiver::Closed => channel.closed = true,
                other => return Err(io::Error::other(format!("unexpected {other:?}"))),
            }
        };
        let (code, text) = match answer {
            Answer::Reply { code, text } => (code, text),
            _ => (451, "4.3.0 Try again later".to_owned()),
        };
        channel.reply(code, &text)?;
        Ok(Next::Go)
    }
}

impl Session {
    /// Whether a mail app can sign in now: once encrypted, or from this
    /// computer on a developer's own port.
    fn can_sign_in(&self) -> bool {
        self.encrypted.is_some() || self.hello.plain_sign_in
    }

    /// Signs a mail app in, with PLAIN or LOGIN (RFC 4954). The server
    /// checks the password, and slows down an address that keeps getting
    /// it wrong.
    fn auth(&mut self, rest: &str) -> io::Result<Next> {
        if self.helo.is_none() {
            return self.wrong(503, "5.5.1 Say EHLO first");
        }
        if self.signed {
            return self.wrong(503, "5.5.1 You're signed in already");
        }
        if self.mail.is_some() {
            return self.wrong(503, "5.5.1 A message is already started");
        }
        if !self.can_sign_in() {
            return self.wrong(538, "5.7.11 Start encryption first, with STARTTLS");
        }
        let (mechanism, initial) = rest.split_once(' ').unwrap_or((rest, ""));
        let initial = initial.trim();
        let signing_in = match mechanism.to_ascii_uppercase().as_str() {
            "PLAIN" => {
                let response = match initial {
                    "" => self.challenge("")?,
                    // An empty first response.
                    "=" => Some(Vec::new()),
                    given => Some(decoded(given)),
                };
                response.map(|response| plain(&response))
            }
            "LOGIN" => {
                let username = match initial {
                    "" => self.challenge("Username:")?,
                    given => Some(decoded(given)),
                };
                match username {
                    Some(username) => self
                        .challenge("Password:")?
                        .map(|password| Some((text(username)?, text(password)?))),
                    None => None,
                }
            }
            _ => return self.wrong(504, "5.5.4 Use PLAIN or LOGIN"),
        };
        let Some(signing_in) = signing_in else {
            // Canceled, or the app hung up.
            let closed = self.channel().closed;
            return match closed {
                true => Ok(Next::Stop),
                false => self.wrong(501, "5.0.0 Signing in was canceled"),
            };
        };
        let Some((username, password)) = signing_in else {
            return self.wrong(501, "5.5.2 That isn't how signing in is written");
        };
        let answer = self.channel().ask(Ask::SignIn { username, password })?;
        match answer {
            Answer::Reply { code: 235, text } => {
                self.signed = true;
                self.reply(235, &text)?;
                Ok(Next::Go)
            }
            Answer::Reply { code, text } => self.wrong(code, &text),
            _ => self.wrong(454, "4.7.0 Try again later"),
        }
    }

    /// Asks the app for the next part of signing in, as `prompt` says.
    /// `None` if it cancels or hangs up. Not base64 comes back as nothing
    /// that works, so it fails as a wrong password would.
    fn challenge(&mut self, prompt: &str) -> io::Result<Option<Vec<u8>>> {
        let line = format!("334 {}\r\n", Base64::encode_string(prompt.as_bytes()));
        self.channel().send(&line)?;
        let Some(Some(answer)) = self.channel().command()? else {
            return Ok(None);
        };
        Ok(match answer.as_slice() {
            b"*" => None,
            answer => Some(decoded(&String::from_utf8_lossy(answer))),
        })
    }
}

/// Base64, or nothing if it isn't.
fn decoded(text: &str) -> Vec<u8> {
    Base64::decode_vec(text.trim()).unwrap_or_default()
}

fn text(bytes: Vec<u8>) -> Option<String> {
    String::from_utf8(bytes).ok()
}

/// The username and password in a PLAIN response: who to act for, who's
/// signing in, and their password, each after a zero byte. Acting for
/// someone else isn't allowed.
fn plain(response: &[u8]) -> Option<(String, String)> {
    let mut parts = response.split(|&b| b == 0);
    let (acting_for, username, password) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || username.is_empty() {
        return None;
    }
    if !acting_for.is_empty() && acting_for != username {
        return None;
    }
    Some((text(username.to_vec())?, text(password.to_vec())?))
}

/// A name a server gives itself: a domain, or an address in brackets.
fn plain_name(name: &str) -> Option<String> {
    let name = name.split_whitespace().next()?;
    let fits = name.len() <= 255
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\' | b'(' | b')' | b';'));
    fits.then(|| name.to_owned())
}

/// The path in `MAIL FROM:<path> params` or `RCPT TO:<path> params`.
fn path_after(rest: &str, word: &str) -> Option<(String, String)> {
    let head = rest.get(..word.len())?;
    if !head.eq_ignore_ascii_case(word) {
        return None;
    }
    let rest = rest[word.len()..].trim_start();
    let rest = rest.strip_prefix('<')?;
    let (path, params) = rest.split_once('>')?;
    // A source route, such as <@a.example,@b.example:sam@example.com>,
    // isn't followed any more.
    let path = match path.starts_with('@') {
        true => path.split_once(':')?.1,
        false => path,
    };
    Some((path.to_owned(), params.trim().to_owned()))
}

/// An address as Accordion keeps it, or `None` if it isn't one: no quotes,
/// spaces, or control characters, which some servers would read
/// differently.
fn plain_address(address: &str) -> Option<String> {
    let (name, domain) = address.rsplit_once('@')?;
    let fits = !name.is_empty()
        && name.len() <= 64
        && !domain.is_empty()
        && address.len() <= 254
        && address
            .chars()
            .all(|c| !c.is_control() && !c.is_whitespace() && !matches!(c, '"' | '\\' | '<' | '>'))
        && domain
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':'));
    fits.then(|| address.to_owned())
}

/// The lookups checking a message needs, asked of the server.
struct Lookups<'a> {
    channel: &'a RefCell<Channel>,
    asked: Cell<u32>,
    /// The names the other server's address has, which the server looked up
    /// before the receiver started.
    names: &'a [String],
}

impl Lookups<'_> {
    fn ask(&self, ask: Ask) -> Answer {
        if self.asked.get() >= MAX_LOOKUPS {
            return Answer::Failed;
        }
        self.asked.set(self.asked.get() + 1);
        self.channel.borrow_mut().ask(ask).unwrap_or(Answer::Failed)
    }
}

/// The name mail-auth looks up. Its caches get only something to hash, so
/// this reads what hashing it writes: a name's bytes, then 0xff.
fn name_of<Q: Hash + ?Sized>(key: &Q) -> String {
    #[derive(Default)]
    struct Bytes(Vec<u8>);
    impl Hasher for Bytes {
        fn finish(&self) -> u64 {
            0
        }
        fn write(&mut self, bytes: &[u8]) {
            self.0.extend_from_slice(bytes);
        }
    }
    let mut bytes = Bytes::default();
    key.hash(&mut bytes);
    let mut bytes = bytes.0;
    if bytes.last() == Some(&0xff) {
        bytes.pop();
    }
    let name = String::from_utf8_lossy(&bytes);
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn not_found() -> Negative {
    Negative {
        code: ResponseCode::NXDomain,
    }
}

fn no_record() -> Negative {
    Negative {
        code: ResponseCode::NoError,
    }
}

/// Answers mail-auth's lookups by asking the server, as if they were all
/// in its cache, so it never looks anything up itself.
impl ResolverCache<Box<str>, TxtRecord> for Lookups<'_> {
    fn get<Q>(&self, key: &Q) -> Option<TxtRecord>
    where
        Box<str>: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let name = name_of(key);
        let records = match self.ask(Ask::Texts { name: name.clone() }) {
            Answer::Found { records } => records,
            Answer::NoName => return Some(TxtRecord::Error(not_found().into())),
            Answer::NoRecord => return Some(TxtRecord::Error(no_record().into())),
            _ => {
                let failed = DnsError::Resolver("the lookup failed".to_owned());
                return Some(TxtRecord::Error(AuthError::Dns(failed)));
            }
        };
        let records: Vec<Vec<u8>> = records.into_iter().map(String::into_bytes).collect();
        // Which record it is goes by its name: one under _domainkey is a
        // key, one under _dmarc a policy, and the rest SPF.
        let parsed = if name.contains("._domainkey.") {
            DomainKey::parse_records(&records).map(|record| TxtRecord::DomainKey(Arc::new(record)))
        } else if name.starts_with("_dmarc.") {
            DmarcRecord::parse_records(&records).map(|record| TxtRecord::Dmarc(Arc::new(record)))
        } else {
            SpfRecord::parse_records(&records).map(|record| TxtRecord::Spf(Arc::new(record)))
        };
        Some(parsed.unwrap_or_else(TxtRecord::Error))
    }

    fn remove<Q>(&self, _: &Q) -> Option<TxtRecord>
    where
        Box<str>: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: TxtRecord, _: std::time::Instant) {}
}

/// A lookup's records, or why there are none. A failed lookup isn't
/// answered, so mail-auth's own resolver, which has nowhere to ask, says
/// so.
fn found<T>(
    answer: Answer,
    read: impl Fn(&str) -> Option<T>,
) -> Option<Result<RecordSet<T>, Negative>> {
    match answer {
        Answer::Found { records } => Some(Ok(RecordSet {
            records: records.iter().filter_map(|record| read(record)).collect(),
            dnssec_status: DnssecStatus::Indeterminate,
        })),
        Answer::NoName => Some(Err(not_found())),
        Answer::NoRecord => Some(Err(no_record())),
        _ => None,
    }
}

impl ResolverCache<Box<str>, Result<RecordSet<Mx>, Negative>> for Lookups<'_> {
    fn get<Q>(&self, key: &Q) -> Option<Result<RecordSet<Mx>, Negative>>
    where
        Box<str>: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let answer = self.ask(Ask::MailServers { name: name_of(key) });
        let mut found = found(answer, |record| {
            let (preference, host) = record.split_once(' ')?;
            Some((preference.parse::<u16>().ok()?, host.to_owned()))
        })?;
        // Grouped by preference, the lowest first, as mail-auth has them.
        Some(found.as_mut().map_or_else(
            |negative| Err(*negative),
            |set| {
                let mut servers: Vec<(u16, String)> = set.records.to_vec();
                servers.sort();
                let mut grouped: Vec<Mx> = Vec::new();
                for (preference, host) in servers {
                    match grouped.last_mut() {
                        Some(last) if last.preference == preference => {
                            let mut exchanges = last.exchanges.to_vec();
                            exchanges.push(host.into());
                            last.exchanges = exchanges.into_boxed_slice();
                        }
                        _ => grouped.push(Mx {
                            preference,
                            exchanges: vec![host.into_boxed_str()].into_boxed_slice(),
                        }),
                    }
                }
                Ok(RecordSet {
                    records: grouped.into(),
                    dnssec_status: DnssecStatus::Indeterminate,
                })
            },
        ))
    }

    fn remove<Q>(&self, _: &Q) -> Option<Result<RecordSet<Mx>, Negative>>
    where
        Box<str>: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: Result<RecordSet<Mx>, Negative>, _: std::time::Instant) {}
}

impl ResolverCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>> for Lookups<'_> {
    fn get<Q>(&self, key: &Q) -> Option<Result<RecordSet<Ipv4Addr>, Negative>>
    where
        Box<str>: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        found(self.ask(Ask::V4 { name: name_of(key) }), |record| {
            record.parse().ok()
        })
    }

    fn remove<Q>(&self, _: &Q) -> Option<Result<RecordSet<Ipv4Addr>, Negative>>
    where
        Box<str>: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: Result<RecordSet<Ipv4Addr>, Negative>, _: std::time::Instant) {
    }
}

impl ResolverCache<Box<str>, Result<RecordSet<Ipv6Addr>, Negative>> for Lookups<'_> {
    fn get<Q>(&self, key: &Q) -> Option<Result<RecordSet<Ipv6Addr>, Negative>>
    where
        Box<str>: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        found(self.ask(Ask::V6 { name: name_of(key) }), |record| {
            record.parse().ok()
        })
    }

    fn remove<Q>(&self, _: &Q) -> Option<Result<RecordSet<Ipv6Addr>, Negative>>
    where
        Box<str>: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: Result<RecordSet<Ipv6Addr>, Negative>, _: std::time::Instant) {
    }
}

/// Only the other server's own address is ever looked up, for SPF's `ptr`,
/// and the server did that before the receiver started.
impl ResolverCache<IpAddr, Result<RecordSet<Box<str>>, Negative>> for Lookups<'_> {
    fn get<Q>(&self, _: &Q) -> Option<Result<RecordSet<Box<str>>, Negative>>
    where
        IpAddr: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        Some(match self.names.is_empty() {
            true => Err(not_found()),
            false => Ok(RecordSet {
                records: self.names.iter().map(|name| name.as_str().into()).collect(),
                dnssec_status: DnssecStatus::Indeterminate,
            }),
        })
    }

    fn remove<Q>(&self, _: &Q) -> Option<Result<RecordSet<Box<str>>, Negative>>
    where
        IpAddr: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: IpAddr, _: Result<RecordSet<Box<str>>, Negative>, _: std::time::Instant) {}
}

impl<'a> DnsCache for Lookups<'a> {
    type Txt = Self;
    type Mx = Self;
    type Ipv4 = Self;
    type Ipv6 = Self;
    type Ptr = Self;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(self)
    }

    fn mx(&self) -> Option<&Self::Mx> {
        Some(self)
    }

    fn ipv4(&self) -> Option<&Self::Ipv4> {
        Some(self)
    }

    fn ipv6(&self) -> Option<&Self::Ipv6> {
        Some(self)
    }

    fn ptr(&self) -> Option<&Self::Ptr> {
        Some(self)
    }
}

/// The domain after the @, in lowercase.
fn domain_of(address: &str) -> Option<String> {
    let domain = address.rsplit_once('@')?.1.trim_end_matches('>').trim();
    (!domain.is_empty()).then(|| domain.to_ascii_lowercase())
}

/// Whether two domains belong together, as DMARC's relaxed rule has it,
/// near enough: one is the other, or under it.
fn aligned(one: &str, other: &str) -> bool {
    one == other || one.ends_with(&format!(".{other}")) || other.ends_with(&format!(".{one}"))
}

/// Checks where a message comes from.
async fn check(
    lookups: &Lookups<'_>,
    message: &[u8],
    client: IpAddr,
    helo: &str,
    host: &str,
    mail_from: &str,
) -> Checks {
    // A resolver with nowhere to ask: every lookup goes through `lookups`.
    let Ok(authenticator) = MessageAuthenticator::new(
        ResolverConfig::from_parts(None, Vec::new(), Vec::new()),
        ResolverOpts::default(),
    ) else {
        return Checks::default();
    };
    let Some(parsed) = AuthenticatedMessage::parse(message) else {
        return Checks {
            from_domain: None,
            sender: None,
            verdict: Verdict::Unknown,
            results: format!("{host}; none"),
        };
    };
    let sender = parsed
        .from_addresses()
        .first()
        .map(|from| from.trim().trim_matches(['<', '>']).to_lowercase())
        .filter(|from| from.contains('@') && from.len() <= 320);
    let from_domain = parsed
        .from_addresses()
        .first()
        .and_then(|from| domain_of(from));
    let dkim = authenticator
        .verify_dkim(Parameters::new(&parsed).with_cache(lookups))
        .await;
    let spf_params = match mail_from.is_empty() {
        true => SpfParameters::helo(client, helo, host),
        false => SpfParameters::mail_from(client, helo, host, mail_from),
    };
    let spf = authenticator
        .verify_spf(Parameters::new(spf_params).with_cache(lookups))
        .await;
    let mail_from_domain = domain_of(mail_from).unwrap_or_else(|| helo.to_ascii_lowercase());
    let dmarc = authenticator
        .verify_dmarc(
            Parameters::new(DmarcParameters::new(
                &parsed,
                &dkim,
                &mail_from_domain,
                &spf,
            ))
            .with_cache(lookups),
        )
        .await;

    let verdict = match dmarc.result() {
        DmarcResult::Pass => Verdict::Pass,
        // The domain's policy says what failing means. With p=none, it's
        // only watching.
        DmarcResult::Fail(_) => match dmarc.policy() {
            Policy::Quarantine | Policy::Reject => Verdict::Fail,
            Policy::None | Policy::Unspecified => Verdict::Unknown,
        },
        DmarcResult::TempError(_) | DmarcResult::PermError(_) => Verdict::Unknown,
        // Without a policy, a signature or SPF for the From's domain is
        // enough, and SPF saying the server can't send for it isn't.
        DmarcResult::None => {
            let from = from_domain.as_deref().unwrap_or_default();
            let signed = dkim.iter().any(|output| {
                output.result() == &DkimResult::Pass
                    && output
                        .signature()
                        .is_some_and(|signature| aligned(&signature.d.to_ascii_lowercase(), from))
            });
            match spf.result() {
                _ if signed => Verdict::Pass,
                SpfResult::Pass if aligned(&mail_from_domain, from) => Verdict::Pass,
                SpfResult::Fail => Verdict::Fail,
                _ => Verdict::Unknown,
            }
        }
    };
    let results = AuthenticationResults::new(host)
        .with_dkim_results(&dkim, from_domain.as_deref().unwrap_or_default())
        .with_spf_result(&spf, &spf_params)
        .with_dmarc_result(&dmarc)
        .to_string();
    Checks {
        from_domain,
        sender,
        verdict,
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_paths_and_addresses_as_servers_send_them() {
        assert_eq!(
            path_after("FROM:<lee@example.org> SIZE=100 BODY=8BITMIME", "FROM:"),
            Some(("lee@example.org".into(), "SIZE=100 BODY=8BITMIME".into()))
        );
        assert_eq!(
            path_after("to: <@relay.example:sam@example.com>", "TO:"),
            Some(("sam@example.com".into(), String::new()))
        );
        assert_eq!(
            path_after("FROM:<>", "FROM:"),
            Some((String::new(), String::new()))
        );
        assert_eq!(path_after("FROM:lee@example.org", "FROM:"), None);
        assert_eq!(
            plain_address("sam@example.com"),
            Some("sam@example.com".into())
        );
        assert_eq!(
            plain_address("Sam@Exämple.com"),
            Some("Sam@Exämple.com".into())
        );
        assert_eq!(plain_address("\"s am\"@example.com"), None);
        assert_eq!(plain_address("sam@example.com\r\nX: y"), None);
        assert_eq!(plain_address("sam"), None);
        assert_eq!(plain_name("mx.example.org"), Some("mx.example.org".into()));
        assert_eq!(plain_name("[203.0.113.5]"), Some("[203.0.113.5]".into()));
        assert_eq!(plain_name("bad;name"), None);
        assert!(aligned("mail.example.com", "example.com"));
        assert!(!aligned("example.com.evil", "example.com"));
    }

    #[test]
    fn reads_the_names_mail_auth_asks_for() {
        let name: Box<str> = "_dmarc.Example.COM.".into();
        assert_eq!(name_of::<str>(&name), "_dmarc.example.com");
    }

    /// A channel whose server side is a list of frames, with what the
    /// receiver writes kept.
    fn channel(sent: &[u8]) -> (Channel, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut theirs_writer = theirs.try_clone().unwrap();
        use std::io::Write;
        theirs_writer
            .write_all(&ToReceiver::Data(sent.to_vec()).encode())
            .unwrap();
        theirs_writer
            .write_all(&ToReceiver::Closed.encode())
            .unwrap();
        let channel = Channel {
            stream: ours,
            input: Vec::new(),
            closed: false,
        };
        (channel, theirs)
    }

    #[test]
    fn a_message_ends_only_at_a_dot_after_crlf() {
        // A lone LF before the dot doesn't end it, so what follows stays in
        // this message rather than starting another.
        let sent = b"Subject: Hi\r\n\r\nOne\n.\nMAIL FROM:<x@y>\r\n..Two\r\n.\r\nQUIT\r\n";
        let (mut channel, _theirs) = channel(sent);
        let (message, too_large) = channel.message(1000).unwrap().unwrap();
        assert!(!too_large);
        assert_eq!(
            message,
            b"Subject: Hi\r\n\r\nOne\n.\nMAIL FROM:<x@y>\r\n.Two\r\n".to_vec()
        );
        assert_eq!(channel.command().unwrap(), Some(Some(b"QUIT".to_vec())));
        assert_eq!(channel.command().unwrap(), None);
    }

    #[test]
    fn a_message_too_large_is_read_to_its_end_and_left_out() {
        let mut sent = b"Subject: Big\r\n\r\n".to_vec();
        sent.extend(std::iter::repeat_n(b'x', 200_000));
        sent.extend(b"\r\n.\r\nQUIT\r\n");
        let (mut channel, _theirs) = channel(&sent);
        let (message, too_large) = channel.message(100_000).unwrap().unwrap();
        assert!(too_large);
        assert!(message.is_empty());
        assert_eq!(channel.command().unwrap(), Some(Some(b"QUIT".to_vec())));
    }

    #[test]
    fn a_long_line_with_a_dot_loses_only_its_first() {
        let mut sent = b"..".to_vec();
        sent.extend(std::iter::repeat_n(b'y', CHUNK * 2));
        sent.extend(b"\r\n.\r\n");
        let (mut channel, _theirs) = channel(&sent);
        let (message, _) = channel.message(u64::MAX).unwrap().unwrap();
        assert_eq!(message.len(), CHUNK * 2 + 3);
        assert!(message.starts_with(b".yy"));
    }
}
