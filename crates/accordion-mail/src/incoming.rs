//! Mail from other servers (decision 44): the server's side of each
//! connection, whose SMTP the receiver in the sandbox speaks
//! ([`crate::smtp_in`]).
//!
//! The server listens on port 25 once there's a domain, and hands each
//! connection here. This passes bytes between the other server and the
//! receiver, starts encryption when the receiver asks, answers its
//! questions, and keeps each message before the receiver says it's taken.
//!
//! A message that fails the checks of where it comes from goes to Spam, with
//! a warning when it's opened. One that says it's from one of this server's
//! own domains, and fails them, is refused.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use accordion_core::db::rusqlite::{self, OptionalExtension, Transaction};
use accordion_core::db::{Database, Migration};
use accordion_core::sql_now;
use accordion_core::storage;
use accordion_core::thumbnails::Thumbnails;
use accordion_module::internet::{Arrival, Connection, Encrypt, LookupError};
use accordion_module::{Internet, Services, Stopping};
use accordion_types::{MessageId, ThreadId, UserId};
use mail_builder::headers::date::Date;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::OWNER;
use crate::addresses::{Addresses, Destination, Directory};
use crate::domains::REPORTS;
use crate::frames::{Answer, Ask, Envelope, FromReceiver, Hello, ToReceiver, Verdict, head};
use crate::reports;
use crate::rules;
use crate::smtp_in;
use crate::spam::{self, MAX_WORDS};
use crate::store::{Error, Insert, Role, Store, arrange, ensure_account, insert, role_id};
use crate::tabs;

pub(crate) const MIGRATION: Migration = Migration {
    version: 9,
    name: "Receive mail from other servers",
    sql: "
        -- What checking where a message from another server came from found.
        CREATE TABLE mail_arrivals (
            message_id BLOB PRIMARY KEY REFERENCES mail_messages (id) ON DELETE CASCADE,
            verdict TEXT NOT NULL CHECK (verdict IN ('pass', 'unknown', 'fail')),
            -- The domain in its From.
            from_domain TEXT,
            -- The other server's address.
            client TEXT NOT NULL,
            arrived_at TEXT NOT NULL
        ) STRICT, WITHOUT ROWID;

        -- Addresses an admin sends a message to from elsewhere, to see that
        -- mail gets in.
        CREATE TABLE mail_receive_tests (
            -- What comes after test- in the address.
            token TEXT PRIMARY KEY,
            domain TEXT NOT NULL REFERENCES mail_domains (name) ON DELETE CASCADE,
            made_at TEXT NOT NULL,
            arrived_at TEXT,
            -- Who it came from, and what the checks found.
            sender TEXT,
            verdict TEXT,
            encrypted INTEGER CHECK (encrypted IN (0, 1))
        ) STRICT, WITHOUT ROWID;

        -- Since when the domain's MX records send its mail here.
        ALTER TABLE mail_domains ADD COLUMN receiving_at TEXT;
        -- The MX records it had before, as JSON, to put back.
        ALTER TABLE mail_domains ADD COLUMN mail_servers_before TEXT;
    ",
};

/// The largest message taken: Gmail's limit for attachments, written out as
/// mail carries them.
pub(crate) const MAX_MESSAGE: u64 = 50 * 1024 * 1024;

/// How many connections the server takes at once, and from one address.
const MAX_SESSIONS: usize = 10;
const MAX_FROM_ONE: u32 = 3;

/// The longest a connection can last.
const SESSION_TIME: Duration = Duration::from_secs(30 * 60);

/// How long the other server can be quiet: SMTP says servers wait at least
/// five minutes for a command, and ten during a message.
const QUIET: Duration = Duration::from_secs(10 * 60);

/// How long encryption has to start, and lookups to answer.
const HANDSHAKE: Duration = Duration::from_secs(30);
const LOOKUP: Duration = Duration::from_secs(20);

/// How many lookups one connection can ask for.
const MAX_LOOKUPS: u32 = 500;

/// How long a test address takes mail.
const TEST_FOR: &str = "-1 hours";

/// The connections the server hands Mail, and what listening needs.
pub(crate) struct Incoming {
    store: Store,
    addresses: Addresses,
    internet: Arc<dyn Internet>,
    thumbnails: Thumbnails,
    arrivals: mpsc::Receiver<Arrival>,
    ears: Ears,
}

/// Turns listening on and off, as domains come and go.
#[derive(Clone)]
pub(crate) struct Ears {
    internet: Arc<dyn Internet>,
    arrivals: mpsc::Sender<Arrival>,
}

impl Ears {
    /// Listens while there's a domain to take mail for.
    pub(crate) fn listen(&self, on: bool) {
        self.internet.receive(on.then(|| self.arrivals.clone()));
    }
}

impl Incoming {
    pub(crate) fn new(store: Store, services: &Services, addresses: Addresses) -> Self {
        let (sender, arrivals) = mpsc::channel(MAX_SESSIONS);
        Self {
            store,
            addresses,
            internet: services.internet.clone(),
            thumbnails: services.thumbnails.clone(),
            arrivals,
            ears: Ears {
                internet: services.internet.clone(),
                arrivals: sender,
            },
        }
    }

    pub(crate) fn ears(&self) -> Ears {
        self.ears.clone()
    }

    /// Takes connections until Mail stops.
    pub(crate) async fn run(mut self, stopping: Stopping) {
        let sessions = Arc::new(Semaphore::new(MAX_SESSIONS));
        let busy: Arc<Mutex<HashMap<IpAddr, u32>>> = Arc::default();
        let session = Arc::new(Session {
            store: self.store.clone(),
            addresses: self.addresses.clone(),
            internet: self.internet.clone(),
            thumbnails: self.thumbnails.clone(),
        });
        let mut running = JoinSet::new();
        let mut stopping = std::pin::pin!(stopping.wait());
        loop {
            let arrival = tokio::select! {
                arrival = self.arrivals.recv() => arrival,
                Some(_) = running.join_next(), if !running.is_empty() => continue,
                () = &mut stopping => None,
            };
            let Some(arrival) = arrival else { break };
            let ip = arrival.from.ip();
            let from_one = {
                let mut busy = busy.lock().unwrap_or_else(PoisonError::into_inner);
                let count = busy.entry(ip).or_default();
                *count += 1;
                *count
            };
            let permit = sessions.clone().try_acquire_owned().ok();
            let (session, busy) = (session.clone(), busy.clone());
            running.spawn(async move {
                match permit {
                    Some(_permit) if from_one <= MAX_FROM_ONE => session.serve(arrival).await,
                    _ => {
                        let mut stream = arrival.stream;
                        let _ = stream
                            .write_all(b"421 4.7.0 Too busy, try again later\r\n")
                            .await;
                    }
                }
                let mut busy = busy.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(count) = busy.get_mut(&ip) {
                    *count -= 1;
                    if *count == 0 {
                        busy.remove(&ip);
                    }
                }
            });
        }
        self.ears.listen(false);
        // The other servers try again with what didn't finish.
        running.abort_all();
    }
}

/// What each connection needs.
struct Session {
    store: Store,
    addresses: Addresses,
    internet: Arc<dyn Internet>,
    thumbnails: Thumbnails,
}

/// The other server's side, before and after encryption.
enum Line {
    Plain(Box<dyn Connection>),
    Encrypted(Box<dyn Connection>),
    /// While encryption starts.
    Changing,
}

impl Line {
    async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(stream) | Self::Encrypted(stream) => stream.read(buffer).await,
            Self::Changing => std::future::pending().await,
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(stream) | Self::Encrypted(stream) => {
                stream.write_all(bytes).await?;
                stream.flush().await
            }
            Self::Changing => Ok(()),
        }
    }
}

/// About the other server, for the messages it brings.
struct Visitor {
    client: IpAddr,
    names: Vec<String>,
    host: String,
}

impl Session {
    async fn serve(&self, arrival: Arrival) {
        let client = arrival.from.ip();
        let names = match tokio::time::timeout(LOOKUP, self.internet.names(client)).await {
            Ok(Ok(names)) => names,
            _ => Vec::new(),
        };
        let host = self
            .addresses
            .sender()
            .unwrap_or_else(|| self.addresses.host());
        let hello = Hello {
            client,
            names: names.clone(),
            host: host.clone(),
            encrypt: arrival.encrypt.is_some(),
            size: MAX_MESSAGE,
            submission: false,
            encrypted: None,
            plain_sign_in: false,
        };
        let visitor = Visitor {
            client,
            names,
            host,
        };
        let desk = Arriving {
            session: self,
            visitor: &visitor,
        };
        let stream: Box<dyn Connection> = Box::new(arrival.stream);
        run_receiver(&self.thumbnails, stream, arrival.encrypt, hello, &desk).await;
    }

    async fn answer(&self, ask: Ask) -> Answer {
        match ask {
            Ask::Recipient { address, .. } => self.recipient(&address).await,
            Ask::Texts { name } => found(within(self.internet.lookup_texts(&name)).await),
            Ask::MailServers { name } => {
                let servers = within(self.internet.mail_servers(&name)).await;
                found(servers.map(|servers| {
                    servers
                        .into_iter()
                        .map(|server| format!("{} {}", server.preference, server.host))
                        .collect()
                }))
            }
            Ask::V4 { name } => self.addresses_of(&name, IpAddr::is_ipv4).await,
            Ask::V6 { name } => self.addresses_of(&name, IpAddr::is_ipv6).await,
            Ask::SignIn { .. } => Answer::reply(502, "5.5.1 Not here"),
        }
    }

    async fn addresses_of(&self, name: &str, kind: fn(&IpAddr) -> bool) -> Answer {
        let addresses = within(self.internet.addresses(name))
            .await
            .and_then(|found| {
                let found: Vec<String> = found
                    .iter()
                    .filter(|address| kind(address))
                    .map(ToString::to_string)
                    .collect();
                match found.is_empty() {
                    true => Err(LookupError::NoRecord),
                    false => Ok(found),
                }
            });
        found(addresses)
    }

    /// Whether to take mail for `address`.
    async fn recipient(&self, address: &str) -> Answer {
        if let Some(token) = self.test_token(address) {
            return match open_test(&self.store.db, &token).await {
                Ok(true) => Answer::reply(250, "2.1.5 OK"),
                Ok(false) => Answer::reply(550, "5.1.1 There's nobody at this address"),
                Err(_) => Answer::reply(451, "4.3.0 Try again later"),
            };
        }
        let directory = match self.addresses.directory().await {
            Ok(directory) => directory,
            Err(_) => return Answer::reply(451, "4.3.0 Try again later"),
        };
        if is_reports(&directory, address) {
            return Answer::reply(250, "2.1.5 OK");
        }
        match destination(&directory, address) {
            Destination::Local(_) | Destination::Group { .. } => Answer::reply(250, "2.1.5 OK"),
            Destination::Nobody => Answer::reply(550, "5.1.1 There's nobody at this address"),
            Destination::Outside(_) | Destination::Elsewhere => Answer::reply(
                550,
                "5.7.1 This server takes mail only for its own addresses",
            ),
            Destination::Invalid => Answer::reply(553, "5.1.3 That isn't an address"),
        }
    }

    /// The token in a test address, such as `test-k3x9q2@mail.home.example.com`.
    fn test_token(&self, address: &str) -> Option<String> {
        let address = address.to_ascii_lowercase();
        let (name, host) = address.rsplit_once('@')?;
        let token = name.strip_prefix("test-")?;
        (Some(host.to_owned()) == self.addresses.sender()).then(|| token.to_owned())
    }

    /// Keeps a message for the addresses it's for, and says how that went.
    async fn deliver(&self, envelope: Envelope, message: Vec<u8>, visitor: &Visitor) -> Answer {
        let directory = match self.addresses.directory().await {
            Ok(directory) => directory,
            Err(_) => return Answer::reply(451, "4.3.0 Try again later"),
        };
        let checks = &envelope.checks;
        if checks.verdict != Verdict::Pass
            && let Some(domain) = &checks.from_domain
            && directory.is_ours(domain)
        {
            return Answer::reply(
                550,
                format!("5.7.1 Mail from other servers can't say it's from {domain}"),
            );
        }
        let mut people: BTreeSet<UserId> = BTreeSet::new();
        let mut tests = Vec::new();
        let mut report = false;
        for address in &envelope.recipients {
            if let Some(token) = self.test_token(address) {
                tests.push(token);
            } else if is_reports(&directory, address) {
                report = true;
            } else {
                match destination(&directory, address) {
                    Destination::Local(local) => {
                        people.insert(local.id);
                    }
                    Destination::Group { members, .. } => {
                        people.extend(members.iter().map(|member| member.id));
                    }
                    _ => {}
                }
            }
        }
        if report && let Err(err) = self.read_reports(&envelope, &message).await {
            tracing::warn!(%err, "couldn't keep a report about a domain's mail");
            return Answer::reply(451, "4.3.0 Try again later");
        }
        for token in tests {
            if let Err(err) = note_test(&self.store.db, &token, &envelope).await {
                tracing::warn!(%err, "couldn't note a test message");
                return Answer::reply(451, "4.3.0 Try again later");
            }
        }
        let original = Sha256::digest(&message);
        let mut contents = trace(&envelope, visitor);
        contents.extend_from_slice(&message);
        let mut full = false;
        let mut problem = false;
        for person in people {
            let id = arrival_id(person, &original);
            match self
                .keep(person, id, &contents, &envelope, visitor.client)
                .await
            {
                Ok(()) => {}
                Err(Error::Storage(storage::Error::QuotaFull)) => full = true,
                Err(err) => {
                    tracing::warn!(%err, "couldn't keep a message from another server");
                    problem = true;
                }
            }
        }
        match (full, problem) {
            (_, true) => Answer::reply(451, "4.3.0 Try again later"),
            (true, false) => Answer::reply(452, "4.2.2 A mailbox here is full, try again later"),
            (false, false) => Answer::reply(250, "2.0.0 Taken"),
        }
    }

    /// Keeps the reports in a message to `dmarc-reports@`, if it passed the
    /// checks: anyone could send one that says it's from Google. One that
    /// can't be read is dropped, since sending it again changes nothing.
    async fn read_reports(&self, envelope: &Envelope, message: &[u8]) -> Result<(), Error> {
        let checks = &envelope.checks;
        let Some(reporter) = checks.from_domain.as_deref() else {
            return Ok(());
        };
        if checks.verdict != Verdict::Pass {
            tracing::info!(%reporter, "dropped a report about a domain's mail that failed the checks");
            return Ok(());
        }
        let reports = match self
            .thumbnails
            .run_command(&[reports::COMMAND], message)
            .await
        {
            Ok(output) => {
                serde_json::from_slice::<Vec<reports::Report>>(&output).unwrap_or_default()
            }
            Err(why) => {
                tracing::info!(%why, %reporter, "couldn't read a report about a domain's mail");
                return Ok(());
            }
        };
        for report in reports {
            reports::keep(&self.store.db, reporter, report).await?;
        }
        Ok(())
    }

    /// Keeps one person's copy, in their Inbox, or in Spam when it failed
    /// the checks. A copy that's already there, from a try that broke off
    /// after it was kept, stays as it is.
    async fn keep(
        &self,
        owner: UserId,
        id: MessageId,
        contents: &[u8],
        envelope: &Envelope,
        client: IpAddr,
    ) -> Result<(), Error> {
        let there: bool = self
            .store
            .db
            .read(move |conn| {
                conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM mail_messages WHERE id = ?1)",
                    [id.as_uuid()],
                    |row| row.get(0),
                )
                .map_err(Error::from)
            })
            .await?;
        if there {
            return Ok(());
        }
        let verdict = envelope.checks.verdict;
        let from_domain = envelope.checks.from_domain.clone();
        let sender = envelope.checks.sender.clone();
        let words: Vec<u32> = envelope.words.iter().take(MAX_WORDS).copied().collect();
        let client = client.to_string();
        self.store
            .storage
            .store_for(owner, OWNER, &id.to_string(), contents, move |tx, blob| {
                ensure_account(tx, owner)?;
                insert(
                    tx,
                    owner,
                    Insert {
                        id,
                        thread: ThreadId::generate(),
                        blob,
                        received: None,
                    },
                )?;
                let inbox = BTreeSet::from([role_id(tx, owner, Role::Inbox)?]);
                arrange(tx, owner, id, &inbox, &BTreeSet::new())?;
                let filtered = verdict != Verdict::Fail
                    && spam::is_spam(
                        tx,
                        owner,
                        sender.as_deref(),
                        verdict == Verdict::Pass,
                        &words,
                    )?;
                // Its tab, for when it's in the Inbox, even from Spam.
                let tab = tabs::sort(
                    tx,
                    owner,
                    sender.as_deref(),
                    verdict == Verdict::Pass,
                    &words,
                )?;
                tabs::set(tx, id, tab)?;
                let spam = verdict == Verdict::Fail || filtered;
                if spam {
                    // Not spam puts it back in the Inbox.
                    let spam = BTreeSet::from([role_id(tx, owner, Role::Spam)?]);
                    arrange(tx, owner, id, &spam, &BTreeSet::new())?;
                }
                let rings = !spam && tabs::rings(tx, owner, tab)?;
                rules::arrived(tx, owner, id, rings)?;
                note_arrival(
                    tx,
                    id,
                    Arrived {
                        verdict,
                        from_domain: from_domain.as_deref(),
                        sender: sender.as_deref(),
                        client: &client,
                        words: &words,
                        filtered,
                    },
                )?;
                Ok::<_, Error>(())
            })
            .await?;
        self.store.tell(owner);
        self.store.unread.notify_one();
        Ok(())
    }
}

/// Whether `address` is where other servers send reports about one of this
/// server's domains.
fn is_reports(directory: &Directory, address: &str) -> bool {
    let lower = address.trim().to_lowercase();
    lower
        .rsplit_once('@')
        .is_some_and(|(name, host)| name == REPORTS && directory.is_ours(host))
}

/// Where mail to `address` goes, with the addresses other servers expect a
/// person to read, such as `postmaster@`, going to the server's owner.
fn destination(directory: &Directory, address: &str) -> Destination {
    let lower = address.trim().to_lowercase();
    if let Some((name, host)) = lower.rsplit_once('@')
        && matches!(name, "postmaster" | "abuse")
        && directory.is_ours(host)
        && let Some(owner) = directory.owner()
    {
        return Destination::Local(owner);
    }
    directory.find(address)
}

/// A copy's ID, from whose it is and the message as it came, so a message
/// sent again after a broken connection isn't kept twice.
fn arrival_id(owner: UserId, original: &[u8]) -> MessageId {
    let mut hash = Sha256::new();
    hash.update(owner.as_uuid().as_bytes());
    hash.update(original);
    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    MessageId::from_uuid(uuid::Builder::from_custom_bytes(bytes).into_uuid())
}

/// The headers that say how a message came: `Received`, then what the
/// checks found.
fn trace(envelope: &Envelope, visitor: &Visitor) -> Vec<u8> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let date = Date::new(i64::try_from(now).unwrap_or_default()).to_rfc822();
    let helo = printable(&envelope.helo);
    let name = visitor
        .names
        .first()
        .map(|name| format!("{} ", printable(name)))
        .unwrap_or_default();
    let with = match &envelope.encrypted {
        Some(version) => format!("ESMTPS ({})", printable(version)),
        None => "ESMTP".to_owned(),
    };
    let received = format!(
        "Received: from {helo} ({name}[{}])\r\n\tby {} with {with};\r\n\t{date}\r\n",
        visitor.client, visitor.host
    );
    // The receiver wrote the results, so they're folded again here, and
    // nothing in them can start a header of its own.
    let results: Vec<String> = envelope
        .checks
        .results
        .split(';')
        .map(|part| printable(part.trim()))
        .filter(|part| !part.is_empty())
        .collect();
    let results = match results.is_empty() {
        true => format!("{}; none", visitor.host),
        false => results.join(";\r\n\t"),
    };
    format!("{received}Authentication-Results: {results}\r\n").into_bytes()
}

/// Text with every line break and control character as a space.
fn printable(text: &str) -> String {
    let text: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What's noted of a message from another server.
struct Arrived<'a> {
    verdict: Verdict,
    from_domain: Option<&'a str>,
    sender: Option<&'a str>,
    client: &'a str,
    words: &'a [u32],
    filtered: bool,
}

fn note_arrival(tx: &Transaction<'_>, id: MessageId, arrived: Arrived<'_>) -> Result<(), Error> {
    tx.prepare_cached(concat!(
        "INSERT INTO mail_arrivals
             (message_id, verdict, from_domain, client, sender, words, filtered, arrived_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ",
        sql_now!(),
        ")"
    ))?
    .execute((
        id.as_uuid(),
        arrived.verdict.as_str(),
        arrived.from_domain,
        arrived.client,
        arrived.sender,
        spam::to_blob(arrived.words),
        arrived.filtered,
    ))?;
    Ok(())
}

/// Which of these messages failed the checks of where they came from.
pub(crate) async fn failing(
    db: &Database,
    ids: Vec<MessageId>,
) -> Result<std::collections::HashSet<MessageId>, Error> {
    db.read(move |conn| {
        let mut failed = std::collections::HashSet::new();
        let mut query = conn.prepare_cached(
            "SELECT 1 FROM mail_arrivals WHERE message_id = ?1 AND verdict = 'fail'",
        )?;
        for id in ids {
            if query.exists([id.as_uuid()])? {
                failed.insert(id);
            }
        }
        Ok::<_, Error>(failed)
    })
    .await
}

/// A test address's token: random, so nobody can guess one.
pub(crate) fn new_token() -> String {
    const LETTERS: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut bytes = [0u8; 10];
    getrandom::fill(&mut bytes).expect("the system has random numbers");
    bytes
        .iter()
        .map(|b| LETTERS[usize::from(*b) % LETTERS.len()] as char)
        .collect()
}

/// Makes a test address's token for `domain`.
pub(crate) async fn make_test(db: &Database, domain: &str) -> Result<String, Error> {
    let token = new_token();
    let (kept, domain) = (token.clone(), domain.to_owned());
    db.write(move |tx| {
        tx.execute(
            &format!(
                "DELETE FROM mail_receive_tests WHERE made_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '{TEST_FOR}')"
            ),
            [],
        )?;
        tx.execute(
            concat!(
                "INSERT INTO mail_receive_tests (token, domain, made_at) VALUES (?1, ?2, ",
                sql_now!(),
                ")"
            ),
            (&kept, &domain),
        )
    })
    .await
    .map_err(Error::from)?;
    Ok(token)
}

async fn open_test(db: &Database, token: &str) -> Result<bool, Error> {
    let token = token.to_owned();
    db.read(move |conn| {
        conn.query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM mail_receive_tests WHERE token = ?1
                     AND made_at >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '{TEST_FOR}'))"
            ),
            [token],
            |row| row.get(0),
        )
        .map_err(Error::from)
    })
    .await
}

async fn note_test(db: &Database, token: &str, envelope: &Envelope) -> Result<(), Error> {
    let token = token.to_owned();
    let sender = printable(&envelope.mail_from);
    let verdict = envelope.checks.verdict.as_str();
    let encrypted = envelope.encrypted.is_some();
    db.write(move |tx| {
        tx.execute(
            concat!(
                "UPDATE mail_receive_tests SET arrived_at = ",
                sql_now!(),
                ", sender = ?2, verdict = ?3, encrypted = ?4 WHERE token = ?1"
            ),
            (token, sender, verdict, encrypted),
        )
    })
    .await
    .map_err(Error::from)?;
    Ok(())
}

/// How a test went, once a message came.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct TestArrival {
    pub at: String,
    pub sender: String,
    pub verdict: String,
    pub encrypted: bool,
}

/// What came to a test address, if anything has.
pub(crate) async fn test_arrival(
    db: &Database,
    domain: &str,
    token: &str,
) -> Result<Option<Option<TestArrival>>, Error> {
    let (domain, token) = (domain.to_owned(), token.to_owned());
    db.read(move |conn| {
        conn.query_row(
            "SELECT arrived_at, sender, verdict, encrypted FROM mail_receive_tests
             WHERE token = ?1 AND domain = ?2",
            (token, domain),
            |row| {
                let at: Option<String> = row.get(0)?;
                Ok(at.map(|at| -> rusqlite::Result<TestArrival> {
                    Ok(TestArrival {
                        at,
                        sender: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        verdict: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        encrypted: row.get::<_, Option<bool>>(3)?.unwrap_or(false),
                    })
                }))
            },
        )
        .optional()?
        .map(Option::transpose)
        .transpose()
        .map_err(Error::from)
    })
    .await
}

async fn within<T>(
    lookup: accordion_module::BoxFuture<Result<T, LookupError>>,
) -> Result<T, LookupError> {
    tokio::time::timeout(LOOKUP, lookup)
        .await
        .unwrap_or_else(|_| Err(LookupError::Failed("timed out".to_owned())))
}

fn found(answer: Result<Vec<String>, LookupError>) -> Answer {
    match answer {
        Ok(records) => Answer::Found { records },
        Err(LookupError::NoName) => Answer::NoName,
        Err(LookupError::NoRecord) => Answer::NoRecord,
        Err(LookupError::Failed(_)) => Answer::Failed,
    }
}

/// Who answers the receiver's questions and takes its messages: the server,
/// for mail from other servers, or for mail apps sending
/// ([`crate::submission`]).
pub(crate) trait Desk: Sync {
    fn answer(&self, ask: Ask) -> impl Future<Output = Answer> + Send;
    fn deliver(&self, envelope: Envelope, message: Vec<u8>) -> impl Future<Output = Answer> + Send;
}

/// Mail from another server.
struct Arriving<'a> {
    session: &'a Session,
    visitor: &'a Visitor,
}

impl Desk for Arriving<'_> {
    async fn answer(&self, ask: Ask) -> Answer {
        self.session.answer(ask).await
    }

    async fn deliver(&self, envelope: Envelope, message: Vec<u8>) -> Answer {
        self.session.deliver(envelope, message, self.visitor).await
    }
}

/// Runs the receiver in the sandbox for one connection, and passes
/// everything between them until either hangs up.
pub(crate) async fn run_receiver(
    thumbnails: &Thumbnails,
    stream: Box<dyn Connection>,
    encrypt: Option<Encrypt>,
    hello: Hello,
    desk: &impl Desk,
) {
    let Ok((ours, theirs)) = UnixStream::pair() else {
        return;
    };
    let theirs = match theirs.into_std().and_then(|theirs| {
        theirs.set_nonblocking(false)?;
        Ok(OwnedFd::from(theirs))
    }) {
        Ok(theirs) => theirs,
        Err(err) => {
            tracing::warn!(%err, "couldn't start the mail receiver");
            return;
        }
    };
    let client = hello.client;
    let receiver = thumbnails.run_connected(&[smtp_in::COMMAND], theirs, SESSION_TIME);
    let talking = tokio::time::timeout(SESSION_TIME, talk(ours, stream, encrypt, hello, desk));
    let (ran, _) = tokio::join!(receiver, talking);
    if let Err(err) = ran {
        tracing::debug!(%err, %client, "the mail receiver stopped");
    }
}

/// Passes everything between the other side and the receiver, until either
/// hangs up.
async fn talk(
    ours: UnixStream,
    stream: Box<dyn Connection>,
    encrypt: Option<Encrypt>,
    hello: Hello,
    desk: &impl Desk,
) {
    let (mut from_receiver, mut to_receiver) = ours.into_split();
    // Frames are read on their own, so reading one is never cut short.
    let (frames, mut incoming) = mpsc::channel(4);
    let reading = tokio::spawn(async move {
        loop {
            let mut first = [0; 5];
            if from_receiver.read_exact(&mut first).await.is_err() {
                return;
            }
            let Ok((kind, length)) = head(first) else {
                return;
            };
            let mut contents = vec![0; length];
            if from_receiver.read_exact(&mut contents).await.is_err() {
                return;
            }
            let Ok(frame) = FromReceiver::decode(kind, contents) else {
                return;
            };
            if frames.send(frame).await.is_err() {
                return;
            }
        }
    });
    let _stop_reading = AbortOnDrop(reading);
    if to_receiver
        .write_all(&ToReceiver::Hello(hello).encode())
        .await
        .is_err()
    {
        return;
    }
    let mut line = Line::Plain(stream);
    let mut buffer = vec![0; 64 * 1024];
    let mut lookups = 0;
    let mut open = true;
    loop {
        let frame = tokio::select! {
            frame = incoming.recv() => frame,
            read = tokio::time::timeout(QUIET, line.read(&mut buffer)), if open => {
                let frame = match read {
                    Ok(Ok(0)) | Ok(Err(_)) => {
                        open = false;
                        ToReceiver::Closed
                    }
                    Ok(Ok(count)) => ToReceiver::Data(buffer[..count].to_vec()),
                    Err(_) => {
                        let _ = line.write(b"421 4.4.2 Too quiet, so hanging up\r\n").await;
                        return;
                    }
                };
                if to_receiver.write_all(&frame.encode()).await.is_err() {
                    return;
                }
                continue;
            }
        };
        let Some(frame) = frame else { return };
        let reply = match frame {
            FromReceiver::Send(bytes) => {
                if line.write(&bytes).await.is_err() {
                    open = false;
                }
                continue;
            }
            FromReceiver::Encrypt(reply) => {
                // Nothing is read between the reply and the handshake,
                // which would take the other side's first TLS message.
                let ready = line.write(&reply).await.is_ok();
                let version = match (std::mem::replace(&mut line, Line::Changing), &encrypt) {
                    (Line::Plain(stream), Some(encrypt)) if ready => {
                        match tokio::time::timeout(HANDSHAKE, encrypt(stream)).await {
                            Ok(Ok((secured, version))) => {
                                line = Line::Encrypted(secured);
                                Some(version)
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                };
                let failed = version.is_none();
                let frame = ToReceiver::Encrypted(version);
                if to_receiver.write_all(&frame.encode()).await.is_err() || failed {
                    return;
                }
                continue;
            }
            FromReceiver::Ask(ask) => {
                lookups += 1;
                match lookups > MAX_LOOKUPS {
                    true => Answer::Failed,
                    false => desk.answer(ask).await,
                }
            }
            FromReceiver::Deliver(envelope, message) => desk.deliver(envelope, message).await,
        };
        let frame = ToReceiver::Answer(reply);
        if to_receiver.write_all(&frame.encode()).await.is_err() {
            return;
        }
    }
}

/// Ends a task when it's dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
