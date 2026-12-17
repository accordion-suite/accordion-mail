//! Handing a message to the servers that take a domain's mail (SMTP), or
//! to a relay that passes it on.
//!
//! Accordion looks up the domain's servers and tries them in turn. What a
//! server answers decides whether someone has the message, won't get it, or
//! is tried again later. The connection is encrypted whenever the other
//! server offers it, and checked as far as the domain asks ([`crate::tls`]).
//! A relay is always encrypted, with a certificate that's valid for its
//! name, before it gets a password.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use accordion_module::Internet;
use accordion_module::internet::{Dane, LookupError, MailServer};
use base64ct::{Base64, Encoding};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::relay::Relay;
use crate::sts::Policy;
use crate::tls::{self, Check, Security};

/// The port mail servers listen on.
const PORT: u16 = 25;

const CONNECT: Duration = Duration::from_secs(30);

/// How long a server may take to answer. Some make every stranger wait, to
/// put off spammers.
const ANSWER: Duration = Duration::from_secs(120);

/// How long sending the message may take, and how long the server may then
/// take to look at it.
const MESSAGE: Duration = Duration::from_secs(600);

/// The most servers, and addresses of each, tried at once.
const MAX_SERVERS: usize = 5;
const MAX_ADDRESSES: usize = 2;

/// The longest answer taken from a server.
const MAX_ANSWER: u64 = 64 * 1024;

/// How much of an answer people are shown.
const MAX_SAID: usize = 400;

/// What became of a message for one address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The server took it, and it's theirs now.
    Taken,
    /// It won't get there, so there's no use in trying again.
    Refused(Reason),
    /// It may get there later.
    Later(Reason),
}

/// Why a message didn't get somewhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    /// There's no such domain, or nothing takes its mail.
    NoServer,
    /// Its servers couldn't be looked up or reached.
    Unreachable,
    /// The server takes messages up to this many bytes.
    TooLarge(u64),
    /// What the server said.
    Said(String),
    /// The domain asks for checked encryption, and its servers' didn't
    /// pass.
    Insecure,
    /// The relay didn't take it, for this reason.
    Relay(String),
}

impl Reason {
    /// How the queue keeps it. [`Self::parse`] reads it.
    pub(crate) fn keep(&self) -> String {
        match self {
            Self::NoServer => "none:".to_owned(),
            Self::Unreachable => "unreachable:".to_owned(),
            Self::TooLarge(most) => format!("large:{most}"),
            Self::Said(said) => format!("said:{said}"),
            Self::Insecure => "insecure:".to_owned(),
            Self::Relay(why) => format!("relay:{why}"),
        }
    }

    pub(crate) fn parse(kept: &str) -> Self {
        match kept.split_once(':') {
            Some(("none", _)) => Self::NoServer,
            Some(("large", most)) => Self::TooLarge(most.parse().unwrap_or_default()),
            Some(("said", said)) => Self::Said(said.to_owned()),
            Some(("insecure", _)) => Self::Insecure,
            Some(("relay", why)) => Self::Relay(why.to_owned()),
            _ => Self::Unreachable,
        }
    }
}

/// How a delivery to one domain went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    /// The last server that answered, if any did.
    pub server: Option<String>,
    /// For each address, in the order they were given.
    pub outcomes: Vec<Outcome>,
}

/// A message on its way to people at one domain.
pub(crate) struct Parcel<'a> {
    /// The name this server goes by, such as `mail.home.example.com`.
    pub hello: &'a str,
    /// Who sent it, where a server that can't deliver it after all says so.
    pub from: &'a str,
    /// The domain, as DNS has it.
    pub domain: &'a str,
    pub to: &'a [String],
    /// The signed message, with whole lines.
    pub message: &'a [u8],
}

/// Which way a message goes.
pub(crate) enum Way<'a> {
    /// To the servers that take the domain's mail, keeping to its MTA-STS
    /// policy if it has one that's enforced.
    Direct(Option<&'a Policy>),
    /// Through the sender's domain's relay.
    Relay(&'a Relay),
}

/// Delivers a message to everyone in `parcel`, as far as their servers let
/// it.
pub(crate) async fn deliver(internet: &dyn Internet, parcel: &Parcel<'_>, way: Way<'_>) -> Report {
    match way {
        Way::Direct(policy) => direct(internet, parcel, policy).await,
        Way::Relay(relay) => through(internet, parcel, relay).await,
    }
}

fn all(parcel: &Parcel<'_>, outcome: Outcome) -> Report {
    Report {
        server: None,
        outcomes: vec![outcome; parcel.to.len()],
    }
}

async fn direct(internet: &dyn Internet, parcel: &Parcel<'_>, policy: Option<&Policy>) -> Report {
    let servers = match servers(internet, parcel.domain).await {
        Ok(servers) => servers,
        Err(outcome) => return all(parcel, outcome),
    };
    let mut server = None;
    let mut best: Option<Failed> = None;
    let mut keep = |failed: Failed| {
        // What a server said beats not reaching one, and a server that may
        // take it later beats one that won't.
        if best.as_ref().is_none_or(|best| failed.rank() > best.rank()) {
            best = Some(failed);
        }
    };
    for host in servers {
        let security = match security(internet, parcel.domain, &host, policy).await {
            Ok(security) => security,
            Err(failed) => {
                tracing::debug!(%host, %failed, "a mail server can't be sent to safely");
                keep(failed);
                continue;
            }
        };
        let addresses = match internet.addresses(&host).await {
            Ok(addresses) => reachable(addresses),
            Err(_) => continue,
        };
        for address in addresses {
            match at(internet, address, &host, parcel, &security).await {
                Ok(outcomes) => {
                    return Report {
                        server: Some(host),
                        outcomes,
                    };
                }
                Err(failed) => {
                    tracing::debug!(%host, %address, %failed, "a mail server didn't take a message");
                    if matches!(failed, Failed::Said { .. }) {
                        server = Some(host.clone());
                    }
                    keep(failed);
                }
            }
        }
    }
    Report {
        server,
        ..all(
            parcel,
            match best {
                Some(Failed::Said { later: false, said }) => Outcome::Refused(Reason::Said(said)),
                Some(Failed::Said { later: true, said }) => Outcome::Later(Reason::Said(said)),
                Some(Failed::Insecure(_)) => Outcome::Later(Reason::Insecure),
                Some(Failed::Broken(_)) | None => Outcome::Later(Reason::Unreachable),
            },
        )
    }
}

/// How the connection to `host` has to be. Signed TLSA records come first,
/// then the domain's MTA-STS policy (RFC 8461, section 2). A server the
/// policy doesn't name isn't sent to at all.
async fn security(
    internet: &dyn Internet,
    domain: &str,
    host: &str,
    policy: Option<&Policy>,
) -> Result<Security, Failed> {
    match internet.dane(domain, host).await {
        Ok(Dane::Records(records)) => return Ok(Security::dane(records)),
        Ok(Dane::None) | Err(LookupError::NoName | LookupError::NoRecord) => {}
        // Someone in between may have changed the answer.
        Err(LookupError::Failed(why)) => {
            return Err(Failed::Insecure(format!(
                "its TLSA records couldn't be checked: {why}"
            )));
        }
    }
    match policy {
        Some(policy) if !policy.allows(host) => Err(Failed::Insecure(
            "the domain's MTA-STS policy doesn't name it".to_owned(),
        )),
        Some(_) => Ok(Security::valid()),
        None => Ok(Security::opportunistic()),
    }
}

/// Says hello to one of `domain`'s servers and leaves, to see that this
/// connection lets mail out.
pub(crate) async fn greets(internet: &dyn Internet, domain: &str, hello: &str) -> bool {
    let Ok(servers) = servers(internet, domain).await else {
        return false;
    };
    for host in servers.iter().take(2) {
        let addresses = internet.addresses(host).await.unwrap_or_default();
        for address in reachable(addresses) {
            let Ok(mut talk) = Talk::start(internet, SocketAddr::new(address, PORT)).await else {
                continue;
            };
            if talk.hello(hello).await.is_ok() {
                talk.quit().await;
                return true;
            }
        }
    }
    false
}

/// The servers that take `domain`'s mail, in the order to try them.
async fn servers(internet: &dyn Internet, domain: &str) -> Result<Vec<String>, Outcome> {
    let mut found = match internet.mail_servers(domain).await {
        Ok(found) => found,
        Err(LookupError::NoRecord | LookupError::NoName) => {
            // A domain that names no mail server takes mail itself, if
            // there's anything at its name.
            return match internet.addresses(domain).await {
                Ok(_) => Ok(vec![domain.to_owned()]),
                Err(LookupError::Failed(_)) => Err(Outcome::Later(Reason::Unreachable)),
                Err(_) => Err(Outcome::Refused(Reason::NoServer)),
            };
        }
        Err(LookupError::Failed(why)) => {
            tracing::debug!(%domain, %why, "couldn't look up a domain's mail servers");
            return Err(Outcome::Later(Reason::Unreachable));
        }
    };
    if found.iter().all(|server| server.host.is_empty()) {
        return Err(Outcome::Refused(Reason::NoServer));
    }
    order(&mut found);
    let mut hosts: Vec<String> = Vec::new();
    for MailServer { host, .. } in found {
        if !host.is_empty() && !hosts.contains(&host) && hosts.len() < MAX_SERVERS {
            hosts.push(host);
        }
    }
    Ok(hosts)
}

/// The lowest preference first, and those with the same one in any order,
/// so their domain's mail spreads over them.
fn order(servers: &mut [MailServer]) {
    let random = SystemRandom::new();
    servers.sort_by_cached_key(|server| {
        let mut any = [0; 4];
        let _ = random.fill(&mut any);
        (server.preference, any)
    });
}

/// The addresses worth trying: IPv4 ones, unless there are none, since
/// large services refuse mail over IPv6 from homes. Never one on this
/// network, which a stranger's record could name.
fn reachable(addresses: Vec<IpAddr>) -> Vec<IpAddr> {
    let outside: Vec<IpAddr> = addresses.into_iter().filter(is_outside).collect();
    first_few(outside)
}

/// IPv4 addresses first, and only a few.
pub(crate) fn first_few(addresses: Vec<IpAddr>) -> Vec<IpAddr> {
    let ipv4: Vec<IpAddr> = addresses.iter().copied().filter(IpAddr::is_ipv4).collect();
    let mut some = if ipv4.is_empty() { addresses } else { ipv4 };
    some.truncate(MAX_ADDRESSES);
    some
}

fn is_outside(address: &IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || a == 0
                // Homes that share an address with others (RFC 6598).
                || (a == 100 && (64..128).contains(&b)))
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local())
        }
    }
}

/// Why one server didn't take a message, so the next is tried.
#[derive(Debug)]
enum Failed {
    Said {
        later: bool,
        said: String,
    },
    /// Its encryption isn't what the domain asks for.
    Insecure(String),
    Broken(io::Error),
}

impl Failed {
    /// Which is worth telling the sender, of the ways servers failed.
    fn rank(&self) -> u8 {
        match self {
            Self::Said { later: true, .. } => 3,
            Self::Said { later: false, .. } => 2,
            Self::Insecure(_) => 1,
            Self::Broken(_) => 0,
        }
    }
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Said { said, .. } => f.write_str(said),
            Self::Insecure(why) => f.write_str(why),
            Self::Broken(err) => write!(f, "{err}"),
        }
    }
}

impl From<io::Error> for Failed {
    fn from(err: io::Error) -> Self {
        Self::Broken(err)
    }
}

/// Delivers a message to the server at `address`.
async fn at(
    internet: &dyn Internet,
    address: IpAddr,
    host: &str,
    parcel: &Parcel<'_>,
    security: &Security,
) -> Result<Vec<Outcome>, Failed> {
    let to = SocketAddr::new(address, PORT);
    let mut talk = Talk::start(internet, to).await?;
    let mut offers = talk.hello(parcel.hello).await?;
    if offers.tls {
        match talk.encrypt(host, &security.check).await {
            Ok(encrypted) => {
                talk = encrypted;
                offers = talk.hello(parcel.hello).await?;
            }
            Err(err) if security.required => {
                return Err(Failed::Insecure(format!(
                    "its encryption didn't pass: {err}"
                )));
            }
            // Offered, but it doesn't work. In the clear is how it would go
            // to a server that doesn't offer it.
            Err(err) => {
                tracing::debug!(%host, %err, "a mail server's encryption doesn't work");
                talk = Talk::start(internet, to).await?;
                offers = talk.hello(parcel.hello).await?;
            }
        }
    } else if security.required {
        talk.quit().await;
        return Err(Failed::Insecure("it doesn't offer encryption".to_owned()));
    }
    hand_over(talk, &offers, parcel).await
}

/// Gives the message to a server that's ready for it.
async fn hand_over(
    mut talk: Talk,
    offers: &Offers,
    parcel: &Parcel<'_>,
) -> Result<Vec<Outcome>, Failed> {
    if let Some(most) = offers.size
        && parcel.message.len() as u64 > most
    {
        talk.quit().await;
        let refused = Outcome::Refused(Reason::TooLarge(most));
        return Ok(vec![refused; parcel.to.len()]);
    }

    let size = match offers.size {
        Some(_) => format!(" SIZE={}", parcel.message.len()),
        None => String::new(),
    };
    let answer = talk
        .ask(&format!("MAIL FROM:<{}>{size}", parcel.from))
        .await?;
    if !answer.is_yes() {
        talk.quit().await;
        return Err(answer.refusal());
    }
    let mut outcomes = Vec::with_capacity(parcel.to.len());
    for to in parcel.to {
        let answer = talk.ask(&format!("RCPT TO:<{to}>")).await?;
        outcomes.push(answer.outcome());
    }
    if !outcomes.contains(&Outcome::Taken) {
        talk.quit().await;
        return Ok(outcomes);
    }
    let answer = talk.ask("DATA").await?;
    let answer = if answer.code == 354 {
        // After this, the server may have the message even if its answer
        // is lost. Then it's sent again, since twice beats never.
        talk.send(parcel.message).await?
    } else {
        answer
    };
    // The server's answer is for everyone it said yes to.
    for outcome in &mut outcomes {
        if *outcome == Outcome::Taken {
            *outcome = answer.outcome();
        }
    }
    talk.quit().await;
    Ok(outcomes)
}

// Relays.

/// Hands a message to a relay or a mail service, such as Gmail's for mail
/// from a Gmail address.
pub(crate) async fn submit(internet: &dyn Internet, parcel: &Parcel<'_>, relay: &Relay) -> Report {
    through(internet, parcel, relay).await
}

/// Delivers a message through a relay. What the relay says about each
/// address counts as a server's would. When the relay itself doesn't work,
/// such as when it refuses the password, everyone waits, so an admin can
/// fix it before anyone hears their message didn't arrive.
async fn through(internet: &dyn Internet, parcel: &Parcel<'_>, relay: &Relay) -> Report {
    let mut why = None;
    for to in relay_addresses(internet, relay).await {
        match relay_at(internet, to, relay, parcel).await {
            Ok(outcomes) => {
                return Report {
                    server: Some(relay.host.clone()),
                    outcomes,
                };
            }
            Err(failed) => {
                tracing::debug!(host = %relay.host, %failed, "a relay didn't take a message");
                why = Some(failed.to_string());
            }
        }
    }
    let why = why.unwrap_or_else(|| format!("Accordion couldn't find {}.", relay.host));
    all(parcel, Outcome::Later(Reason::Relay(why)))
}

async fn relay_addresses(internet: &dyn Internet, relay: &Relay) -> Vec<SocketAddr> {
    let addresses = internet.addresses(&relay.host).await.unwrap_or_default();
    first_few(addresses)
        .into_iter()
        .map(|address| SocketAddr::new(address, relay.port))
        .collect()
}

async fn relay_at(
    internet: &dyn Internet,
    to: SocketAddr,
    relay: &Relay,
    parcel: &Parcel<'_>,
) -> Result<Vec<Outcome>, Failed> {
    let (talk, offers) = relay_open(internet, to, relay, parcel.hello).await?;
    hand_over(talk, &offers, parcel).await
}

/// Connects to a relay, encrypted with a certificate that's valid for its
/// name, and signs in.
async fn relay_open(
    internet: &dyn Internet,
    to: SocketAddr,
    relay: &Relay,
    hello: &str,
) -> Result<(Talk, Offers), Failed> {
    let mut talk = match relay.starts_encrypted() {
        true => Talk::start_encrypted(internet, to, &relay.host).await?,
        false => Talk::start(internet, to).await?,
    };
    let mut offers = talk.hello(hello).await?;
    if !relay.starts_encrypted() {
        if !offers.tls {
            talk.quit().await;
            return Err(Failed::Insecure(format!(
                "{} doesn't offer encryption, so Accordion didn't send it the password.",
                relay.host
            )));
        }
        talk = talk
            .encrypt(&relay.host, &Check::Valid)
            .await
            .map_err(|err| {
                Failed::Insecure(format!(
                    "{}'s certificate isn't valid for its name, so Accordion didn't send it the \
                 password ({err}).",
                    relay.host
                ))
            })?;
        offers = talk.hello(hello).await?;
    }
    talk.sign_in(&offers, &relay.host, &relay.username, &relay.password)
        .await?;
    Ok((talk, offers))
}

/// Connects to a relay and signs in, to see that its settings work.
pub(crate) async fn check_relay(
    internet: &dyn Internet,
    relay: &Relay,
    hello: &str,
) -> Result<(), String> {
    let mut why = None;
    for to in relay_addresses(internet, relay).await {
        match relay_open(internet, to, relay, hello).await {
            Ok((talk, _)) => {
                talk.quit().await;
                return Ok(());
            }
            Err(failed) => why = Some(failed),
        }
    }
    Err(match why {
        Some(Failed::Broken(err)) => format!(
            "Accordion couldn't reach {} on port {} ({}). Check the server and port.",
            relay.host,
            relay.port,
            err.to_string().trim_end_matches('.')
        ),
        Some(failed) => failed.to_string(),
        None => format!(
            "Accordion couldn't find {}. Check the server's name.",
            relay.host
        ),
    })
}

/// What a server answered.
struct Answer {
    code: u16,
    lines: Vec<String>,
}

impl Answer {
    fn is_yes(&self) -> bool {
        (200..300).contains(&self.code)
    }

    /// The answer as people are shown it.
    fn said(&self) -> String {
        let text = self.lines.join(" ");
        let text: String = text
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_SAID)
            .collect();
        format!("{} {text}", self.code).trim_end().to_owned()
    }

    fn refusal(&self) -> Failed {
        Failed::Said {
            later: self.code < 500,
            said: self.said(),
        }
    }

    fn outcome(&self) -> Outcome {
        match self.code {
            200..300 => Outcome::Taken,
            500.. => Outcome::Refused(Reason::Said(self.said())),
            _ => Outcome::Later(Reason::Said(self.said())),
        }
    }
}

/// What a server says it can do.
#[derive(Default)]
struct Offers {
    tls: bool,
    /// The largest message it takes, if it says.
    size: Option<u64>,
    /// The ways it lets clients sign in, such as `PLAIN`.
    auth: Vec<String>,
}

pub(crate) trait Connection: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Connection for T {}

/// A conversation with a mail server.
struct Talk(BufReader<Box<dyn Connection>>);

impl Talk {
    /// Connects, and waits for the server's greeting.
    async fn start(internet: &dyn Internet, to: SocketAddr) -> Result<Self, Failed> {
        let stream = within(CONNECT, internet.connect(to)).await?;
        Self::greeted(Self(BufReader::new(Box::new(stream)))).await
    }

    /// Connects encrypted from the start, as on port 465, and waits for the
    /// greeting.
    async fn start_encrypted(
        internet: &dyn Internet,
        to: SocketAddr,
        host: &str,
    ) -> Result<Self, Failed> {
        let stream = within(CONNECT, internet.connect(to)).await?;
        let stream = tls_connect(host, &Check::Valid, stream)
            .await
            .map_err(|err| {
                Failed::Insecure(format!(
                    "{host}'s certificate isn't valid for its name, so Accordion didn't send it \
                     the password ({err})."
                ))
            })?;
        Self::greeted(Self(BufReader::new(Box::new(stream)))).await
    }

    async fn greeted(mut self) -> Result<Self, Failed> {
        let greeting = within(ANSWER, self.answer()).await?;
        if !greeting.is_yes() {
            return Err(greeting.refusal());
        }
        Ok(self)
    }

    async fn hello(&mut self, name: &str) -> Result<Offers, Failed> {
        let answer = self.ask(&format!("EHLO {name}")).await?;
        if !answer.is_yes() {
            // A server from before EHLO.
            let answer = self.ask(&format!("HELO {name}")).await?;
            return match answer.is_yes() {
                true => Ok(Offers::default()),
                false => Err(answer.refusal()),
            };
        }
        let mut offers = Offers::default();
        // The first line is the server's name.
        for line in answer.lines.iter().skip(1) {
            let mut words = line.split(|c: char| c.is_whitespace() || c == '=');
            match words
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase()
                .as_str()
            {
                "STARTTLS" => offers.tls = true,
                "SIZE" => {
                    offers.size = words
                        .next()
                        .and_then(|size| size.parse().ok())
                        .filter(|size| *size > 0);
                }
                "AUTH" => offers.auth.extend(
                    words
                        .filter(|word| !word.is_empty())
                        .map(str::to_ascii_uppercase),
                ),
                _ => {}
            }
        }
        Ok(offers)
    }

    /// Goes on encrypted, checking the certificate as `check` says.
    async fn encrypt(mut self, host: &str, check: &Check) -> Result<Self, Failed> {
        let answer = self.ask("STARTTLS").await?;
        if !answer.is_yes() {
            return Err(answer.refusal());
        }
        // Anything already here came in the clear, so it isn't the server's.
        if !self.0.buffer().is_empty() {
            return Err(io::Error::other("more came before encryption began").into());
        }
        let stream = tls_connect(host, check, self.0.into_inner()).await?;
        Ok(Self(BufReader::new(Box::new(stream))))
    }

    /// Signs in to a relay or a mail service, with the first way it offers
    /// that Accordion knows.
    async fn sign_in(
        &mut self,
        offers: &Offers,
        host: &str,
        user: &str,
        password: &str,
    ) -> Result<(), Failed> {
        let answer = if offers.auth.iter().any(|way| way == "PLAIN") {
            let both = Base64::encode_string(format!("\0{user}\0{password}").as_bytes());
            self.ask(&format!("AUTH PLAIN {both}")).await?
        } else if offers.auth.iter().any(|way| way == "LOGIN") {
            let asked = self.ask("AUTH LOGIN").await?;
            if asked.code != 334 {
                return Err(signed_out(host, &asked));
            }
            let asked = self.ask(&Base64::encode_string(user.as_bytes())).await?;
            if asked.code != 334 {
                return Err(signed_out(host, &asked));
            }
            self.ask(&Base64::encode_string(password.as_bytes()))
                .await?
        } else {
            return Err(Failed::Said {
                later: true,
                said: format!(
                    "{host} doesn't offer a way to sign in that Accordion knows (PLAIN or LOGIN)."
                ),
            });
        };
        match answer.code {
            235 => Ok(()),
            _ => Err(signed_out(host, &answer)),
        }
    }

    async fn ask(&mut self, line: &str) -> io::Result<Answer> {
        within(ANSWER, async {
            self.0.write_all(format!("{line}\r\n").as_bytes()).await?;
            self.0.flush().await?;
            self.answer().await
        })
        .await
    }

    /// Sends the message itself, and returns what the server says about it.
    async fn send(&mut self, message: &[u8]) -> io::Result<Answer> {
        let wire = with_dots(message);
        within(MESSAGE, async {
            self.0.write_all(&wire).await?;
            self.0.flush().await
        })
        .await?;
        within(MESSAGE, self.answer()).await
    }

    async fn answer(&mut self) -> io::Result<Answer> {
        let odd = || io::Error::new(io::ErrorKind::InvalidData, "the answer isn't SMTP");
        let mut left = MAX_ANSWER;
        let mut lines = Vec::new();
        loop {
            let mut line = Vec::new();
            let read = (&mut self.0)
                .take(left)
                .read_until(b'\n', &mut line)
                .await?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if line.last() != Some(&b'\n') {
                return Err(odd());
            }
            left -= read as u64;
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end();
            // Such as "250-SIZE 1000", with a space in the last line.
            let code = line.get(..3).and_then(|code| code.parse().ok());
            let Some(code @ 200..600) = code else {
                return Err(odd());
            };
            lines.push(line.get(4..).unwrap_or_default().to_owned());
            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok(Answer { code, lines });
            }
        }
    }

    /// Leaves politely. What was decided stays so, whatever it says.
    async fn quit(mut self) {
        let _ = timeout(Duration::from_secs(5), self.ask("QUIT")).await;
    }
}

/// Why a relay or mail service didn't let Accordion sign in.
fn signed_out(host: &str, answer: &Answer) -> Failed {
    Failed::Said {
        later: true,
        said: format!(
            "{host} didn't accept the username and password. It said: {}",
            answer.said()
        ),
    }
}

pub(crate) async fn tls_connect<S: AsyncRead + AsyncWrite + Unpin>(
    host: &str,
    check: &Check,
    stream: S,
) -> io::Result<tokio_rustls::client::TlsStream<S>> {
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    let connector = TlsConnector::from(Arc::new(tls::config(check)?));
    within(CONNECT, connector.connect(name, stream)).await
}

/// A message as it goes over the connection. A line with only a dot ends
/// it, so a line that starts with one gets another, which the server takes
/// off.
fn with_dots(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + message.len() / 100 + 3);
    for line in message.split_inclusive(|byte| *byte == b'\n') {
        if line.starts_with(b".") {
            out.push(b'.');
        }
        out.extend_from_slice(line);
    }
    out.extend_from_slice(b".\r\n");
    out
}

pub(crate) async fn within<T>(
    limit: Duration,
    work: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    timeout(limit, work)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_off_this_network() {
        let all: Vec<IpAddr> = [
            "192.168.1.1",
            "10.0.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "100.64.0.1",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
            "2001:db8::25",
            "203.0.113.25",
            "203.0.113.26",
            "203.0.113.27",
        ]
        .iter()
        .map(|ip| ip.parse().unwrap())
        .collect();
        let named =
            |ips: &[&str]| -> Vec<IpAddr> { ips.iter().map(|ip| ip.parse().unwrap()).collect() };
        assert_eq!(reachable(all[..10].to_vec()), named(&[]));
        assert_eq!(reachable(all[..11].to_vec()), named(&["2001:db8::25"]));
        assert_eq!(
            reachable(all.clone()),
            named(&["203.0.113.25", "203.0.113.26"])
        );
    }

    #[test]
    fn a_dot_in_the_message_doesnt_end_it() {
        assert_eq!(
            with_dots(b"A: b\r\n\r\n.\r\n..c\r\nd.\r\n"),
            b"A: b\r\n\r\n..\r\n...c\r\nd.\r\n.\r\n"
        );
    }

    #[test]
    fn keeps_reasons() {
        for reason in [
            Reason::NoServer,
            Reason::Unreachable,
            Reason::TooLarge(25_000_000),
            Reason::Said("550 5.1.1 No such user: lee".into()),
            Reason::Insecure,
            Reason::Relay("The relay didn't accept the username and password.".into()),
        ] {
            assert_eq!(Reason::parse(&reason.keep()), reason);
        }
    }
}
