//! A person's other accounts, such as their Gmail or Yahoo Mail (decision
//! 44, "Your other accounts").
//!
//! Accordion copies each account's mail over IMAP with an app password,
//! newest first, then looks for new mail every few minutes until the
//! person removes the account. Mail that arrives there goes to the
//! account's own Inbox, a mailbox of the person's that the sidebar shows
//! apart from their labels, and what they do with it here stays here.
//! Mail they write from the address goes through the account's own SMTP
//! server, with the same password.
//!
//! Each message comes once: Gmail's ID for it, or its Message-ID at that
//! address, is noted in `mail_imported`, as Takeout's import does, so a
//! message brought both ways is kept where it came first, and one deleted
//! here doesn't come back.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use accordion_core::db::Migration;
use accordion_core::db::rusqlite::{self, OptionalExtension, Row, Transaction};
use accordion_core::sql_now;
use accordion_module::{Internet, Services, Stopping};
use accordion_types::{MailboxId, MessageId, ThreadId, UserId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::OWNER;
use crate::imap::{self, About, Failed, Folder, Server, Session};
use crate::importer::gmail_thread;
use crate::message::MAX_MESSAGE;
use crate::relay::Relay;
use crate::smtp;
use crate::store::{
    self, Error, Flag, Insert, Role, Store, arrange, ensure_account, insert, label_named, role_id,
    set_flag,
};

pub(crate) const MIGRATION: Migration = Migration {
    version: 17,
    name: "Fetch mail from other accounts",
    sql: "
        CREATE TABLE mail_linked (
            id BLOB PRIMARY KEY CHECK (length(id) = 16),
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            -- In lowercase.
            address TEXT NOT NULL,
            -- The name mail from it goes out with, if not the person's own.
            name TEXT,
            -- One of the services Accordion knows, such as 'gmail'.
            provider TEXT,
            imap_host TEXT NOT NULL,
            imap_port INTEGER NOT NULL CHECK (imap_port BETWEEN 1 AND 65535),
            smtp_host TEXT NOT NULL,
            smtp_port INTEGER NOT NULL CHECK (smtp_port BETWEEN 1 AND 65535),
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            -- Its own Inbox.
            inbox_id BLOB NOT NULL UNIQUE REFERENCES mail_mailboxes (id),
            added_at TEXT NOT NULL,
            -- When it was last looked at without a problem.
            fetched_at TEXT,
            -- How many messages it has brought, and whether some that were
            -- already there are still to come.
            brought INTEGER NOT NULL DEFAULT 0,
            catching_up INTEGER NOT NULL DEFAULT 1 CHECK (catching_up IN (0, 1)),
            -- Messages too large to keep, which stay there.
            too_large INTEGER NOT NULL DEFAULT 0,
            -- Why the last look failed, until one works.
            problem TEXT,
            -- Whether that was the password.
            signed_out INTEGER NOT NULL DEFAULT 0 CHECK (signed_out IN (0, 1)),
            tries INTEGER NOT NULL DEFAULT 0,
            next_at TEXT NOT NULL,
            UNIQUE (owner_id, address)
        ) STRICT, WITHOUT ROWID;

        -- How far each of an account's folders has come.
        CREATE TABLE mail_linked_folders (
            linked_id BLOB NOT NULL REFERENCES mail_linked (id) ON DELETE CASCADE,
            -- As the server names it.
            name TEXT NOT NULL,
            uid_validity INTEGER NOT NULL,
            -- Messages with higher UIDs are new.
            top INTEGER NOT NULL,
            -- Messages with lower UIDs are still to bring: none at 1.
            bottom INTEGER NOT NULL,
            PRIMARY KEY (linked_id, name)
        ) STRICT, WITHOUT ROWID;

        -- Which account each message came from, so Move to Inbox takes it
        -- back to that account's, and an answer goes from its address.
        CREATE TABLE mail_linked_messages (
            message_id BLOB PRIMARY KEY REFERENCES mail_messages (id) ON DELETE CASCADE,
            linked_id BLOB NOT NULL REFERENCES mail_linked (id) ON DELETE CASCADE
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_linked_messages_linked ON mail_linked_messages (linked_id);

        -- Mail written from an account's address goes through its server.
        ALTER TABLE mail_outside ADD COLUMN linked_id BLOB
            REFERENCES mail_linked (id) ON DELETE SET NULL;
    ",
};

/// Where `mail_imported` says a message came from, when it isn't Gmail.
const IMAP: &str = "imap";
const GMAIL: &str = "gmail";

/// The most accounts one person can add.
pub(crate) const MAX_ACCOUNTS: i64 = 10;

/// How often each account is looked at for new mail.
const EVERY: Duration = Duration::from_secs(3 * 60);

/// How long one look goes on bringing mail that was already there, before
/// the others get a turn and new mail is looked for again.
const ROUND: Duration = Duration::from_secs(4 * 60);

/// How many accounts are looked at together.
const AT_ONCE: usize = 4;

/// How many messages are asked about at once, then fetched at once.
const ASK: usize = 100;
const FETCH_MESSAGES: usize = 50;
const FETCH_BYTES: u64 = 16 << 20;

/// Minutes until the next look, after each failure in a row.
const WAITS: [u32; 5] = [3, 10, 30, 60, 60];

/// The longest pause before looking at the clock again, since a computer
/// that slept doesn't count the time.
const LONGEST: Duration = Duration::from_secs(10 * 60);

/// How long to wait when the accounts themselves can't be read.
const RETRY: Duration = Duration::from_secs(30);

/// Gmail's labels for messages that aren't the person's mail.
const DRAFT_LABEL: &str = "\\draft";

/// An account of the person's, as its ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LinkedId(Uuid);

impl LinkedId {
    fn generate() -> Self {
        Self(Uuid::new_v4())
    }

    pub(crate) fn as_uuid(&self) -> &Uuid {
        &self.0
    }

    pub(crate) fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }
}

impl std::fmt::Display for LinkedId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::str::FromStr for LinkedId {
    type Err = uuid::Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(text).map(Self)
    }
}

/// A mail service Accordion knows.
pub(crate) struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    /// Its own addresses' domains.
    domains: &'static [&'static str],
    /// How the names of its mail servers end, for its customers' own
    /// domains.
    mail_servers: &'static [&'static str],
    pub imap: (&'static str, u16),
    pub smtp: (&'static str, u16),
    /// Where its app passwords are made, if Accordion knows.
    pub app_passwords: Option<&'static str>,
    /// Why it can't be added, for those that take only their own sign-in.
    pub refused: Option<&'static str>,
}

pub(crate) static PROVIDERS: &[Provider] = &[
    Provider {
        id: "gmail",
        name: "Gmail",
        domains: &["gmail.com", "googlemail.com"],
        mail_servers: &["google.com", "googlemail.com"],
        imap: ("imap.gmail.com", 993),
        smtp: ("smtp.gmail.com", 465),
        app_passwords: Some("https://myaccount.google.com/apppasswords"),
        refused: None,
    },
    Provider {
        id: "yahoo",
        name: "Yahoo Mail",
        domains: &[
            "yahoo.com",
            "ymail.com",
            "rocketmail.com",
            "yahoo.co.uk",
            "yahoo.ca",
            "yahoo.com.au",
            "yahoo.co.nz",
            "yahoo.co.in",
            "yahoo.fr",
            "yahoo.de",
            "yahoo.es",
            "yahoo.it",
        ],
        mail_servers: &[],
        imap: ("imap.mail.yahoo.com", 993),
        smtp: ("smtp.mail.yahoo.com", 465),
        app_passwords: Some("https://login.yahoo.com/account/security"),
        refused: None,
    },
    Provider {
        id: "aol",
        name: "AOL Mail",
        domains: &["aol.com", "aim.com"],
        mail_servers: &[],
        imap: ("imap.aol.com", 993),
        smtp: ("smtp.aol.com", 465),
        app_passwords: Some("https://login.aol.com/account/security"),
        refused: None,
    },
    Provider {
        id: "icloud",
        name: "iCloud Mail",
        domains: &["icloud.com", "me.com", "mac.com"],
        mail_servers: &["mail.icloud.com"],
        imap: ("imap.mail.me.com", 993),
        smtp: ("smtp.mail.me.com", 587),
        app_passwords: Some("https://account.apple.com"),
        refused: None,
    },
    Provider {
        id: "fastmail",
        name: "Fastmail",
        domains: &["fastmail.com", "fastmail.fm"],
        mail_servers: &["messagingengine.com"],
        imap: ("imap.fastmail.com", 993),
        smtp: ("smtp.fastmail.com", 465),
        app_passwords: None,
        refused: None,
    },
    Provider {
        id: "zoho",
        name: "Zoho Mail",
        domains: &["zoho.com", "zohomail.com"],
        mail_servers: &["zoho.com"],
        imap: ("imap.zoho.com", 993),
        smtp: ("smtp.zoho.com", 465),
        app_passwords: None,
        refused: None,
    },
    Provider {
        id: "outlook",
        name: "Outlook.com",
        domains: &[
            "outlook.com",
            "hotmail.com",
            "live.com",
            "msn.com",
            "hotmail.co.uk",
            "outlook.com.au",
            "live.com.au",
        ],
        mail_servers: &["outlook.com"],
        imap: ("outlook.office365.com", 993),
        smtp: ("smtp.office365.com", 587),
        app_passwords: None,
        refused: Some(
            "Outlook and Hotmail accounts can't be added yet, because Microsoft lets other apps \
             in only through its own sign-in.",
        ),
    },
    Provider {
        id: "proton",
        name: "Proton Mail",
        domains: &["proton.me", "protonmail.com", "protonmail.ch", "pm.me"],
        mail_servers: &["protonmail.ch"],
        imap: ("127.0.0.1", 1143),
        smtp: ("127.0.0.1", 1025),
        app_passwords: None,
        refused: Some(
            "Proton Mail accounts can't be added, because Proton lets other apps in only \
             through Proton Mail Bridge on a computer.",
        ),
    },
];

/// Where an account's mail is, and how to sign in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Servers {
    pub imap_host: String,
    pub imap_port: u16,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub username: String,
}

/// What Accordion makes of an address, before the person adds it.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Guess {
    /// The service, if Accordion knows it.
    pub provider: Option<ProviderView>,
    pub servers: Servers,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ProviderView {
    pub id: &'static str,
    pub name: &'static str,
    pub app_passwords: Option<&'static str>,
}

/// An account, as its owner sees it. The password never leaves.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct AccountView {
    pub id: LinkedId,
    pub address: String,
    pub name: Option<String>,
    pub provider: Option<ProviderView>,
    pub servers: Servers,
    pub inbox: MailboxId,
    pub added_at: String,
    pub fetched_at: Option<String>,
    pub brought: u64,
    /// Whether some of the mail that was already there is still to come.
    pub catching_up: bool,
    pub too_large: u64,
    pub problem: Option<String>,
    /// Whether the problem is the password.
    pub signed_out: bool,
}

/// An account, with what's needed to reach it.
#[derive(Clone, Debug)]
pub(crate) struct Account {
    pub id: LinkedId,
    pub owner: UserId,
    pub address: String,
    pub name: Option<String>,
    pub servers: Servers,
    pub password: String,
    pub inbox: MailboxId,
    provider: Option<String>,
}

impl Account {
    fn imap(&self) -> Server {
        Server {
            host: self.servers.imap_host.clone(),
            port: self.servers.imap_port,
        }
    }

    /// Its SMTP server, as a relay for its own address.
    pub(crate) fn relay(&self) -> Relay {
        relay_of(&self.servers, &self.password)
    }

    fn is_gmail(&self) -> bool {
        self.provider.as_deref() == Some("gmail")
    }

    /// What to call it, in what people are told.
    pub(crate) fn service(&self) -> String {
        provider(self.provider.as_deref()).map_or_else(
            || self.servers.imap_host.clone(),
            |known| known.name.to_owned(),
        )
    }
}

fn relay_of(servers: &Servers, password: &str) -> Relay {
    Relay {
        domain: String::new(),
        service: None,
        host: servers.smtp_host.clone(),
        port: servers.smtp_port,
        username: servers.username.clone(),
        password: password.to_owned(),
        everything: true,
        spf: None,
        problem: None,
        problem_at: None,
    }
}

fn provider(id: Option<&str>) -> Option<&'static Provider> {
    let id = id?;
    PROVIDERS.iter().find(|known| known.id == id)
}

fn view_of(known: &Provider) -> ProviderView {
    ProviderView {
        id: known.id,
        name: known.name,
        app_passwords: known.app_passwords,
    }
}

/// Why an account couldn't be added or changed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AddError {
    #[error("Enter an email address, such as sam@example.com.")]
    Address,

    #[error("You've added that account already.")]
    Taken,

    #[error("You can add up to {MAX_ACCOUNTS} accounts. Remove one first.")]
    TooMany,

    #[error("{0}")]
    Refused(&'static str),

    #[error("{0}")]
    Check(String),

    #[error("That account isn't here. It may have been removed.")]
    NotFound,

    #[error(transparent)]
    Store(#[from] Error),
}

impl From<rusqlite::Error> for AddError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Store(err.into())
    }
}

/// What Accordion makes of `address`: the service it's with, and where its
/// servers are. A service that takes only its own sign-in is refused.
pub(crate) async fn guess(internet: &dyn Internet, address: &str) -> Result<Guess, AddError> {
    let address = tidy(address)?;
    let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
    let mut known = PROVIDERS
        .iter()
        .find(|known| known.domains.contains(&domain));
    if known.is_none() {
        // The person's own domain, with one of these services.
        let servers = internet.mail_servers(domain).await.unwrap_or_default();
        known = PROVIDERS.iter().find(|known| {
            servers.iter().any(|server| {
                let host = server.host.trim_end_matches('.').to_ascii_lowercase();
                known
                    .mail_servers
                    .iter()
                    .any(|end| host == *end || host.ends_with(&format!(".{end}")))
            })
        });
    }
    if let Some(refused) = known.and_then(|known| known.refused) {
        return Err(AddError::Refused(refused));
    }
    let servers = match known {
        Some(known) => Servers {
            imap_host: known.imap.0.to_owned(),
            imap_port: known.imap.1,
            smtp_host: known.smtp.0.to_owned(),
            smtp_port: known.smtp.1,
            username: address.clone(),
        },
        None => Servers {
            imap_host: format!("imap.{domain}"),
            imap_port: imap::ENCRYPTED_PORT,
            smtp_host: format!("smtp.{domain}"),
            smtp_port: 465,
            username: address.clone(),
        },
    };
    Ok(Guess {
        provider: known.map(view_of),
        servers,
    })
}

/// An address in lowercase, if it looks like one.
fn tidy(address: &str) -> Result<String, AddError> {
    let address = address.trim().to_lowercase();
    let ok = address.len() <= 320
        && address.rsplit_once('@').is_some_and(|(name, domain)| {
            !name.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !address.chars().any(|c| c.is_whitespace() || c.is_control())
        });
    match ok {
        true => Ok(address),
        false => Err(AddError::Address),
    }
}

/// Checks a host name and port someone typed.
fn checked_servers(servers: Servers) -> Result<Servers, AddError> {
    let host_ok = |host: &str| {
        !host.is_empty()
            && host.len() <= 253
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    };
    if !host_ok(&servers.imap_host)
        || !host_ok(&servers.smtp_host)
        || servers.imap_port == 0
        || servers.smtp_port == 0
    {
        return Err(AddError::Check(
            "Check the servers: each is a name such as imap.example.com, with a port.".to_owned(),
        ));
    }
    if servers.username.trim().is_empty() || servers.username.len() > 320 {
        return Err(AddError::Check("Enter the username.".to_owned()));
    }
    Ok(Servers {
        imap_host: servers.imap_host.to_ascii_lowercase(),
        smtp_host: servers.smtp_host.to_ascii_lowercase(),
        username: servers.username.trim().to_owned(),
        ..servers
    })
}

/// Signs in to both servers, to see that they work.
async fn check(
    internet: &dyn Internet,
    servers: &Servers,
    password: &str,
    hello: &str,
    service: &str,
) -> Result<(), AddError> {
    let imap = Server {
        host: servers.imap_host.clone(),
        port: servers.imap_port,
    };
    match Session::open(internet, &imap, &servers.username, password).await {
        Ok(session) => session.close().await,
        Err(failed) => return Err(AddError::Check(in_words(&failed, &imap, service))),
    }
    smtp::check_relay(internet, &relay_of(servers, password), hello)
        .await
        .map_err(AddError::Check)
}

/// What went wrong with an account's server, for its owner.
fn in_words(failed: &Failed, server: &Server, service: &str) -> String {
    match failed {
        Failed::Broken(err) => format!(
            "Accordion couldn't reach {} on port {} ({}). Check the server and port.",
            server.host,
            server.port,
            err.to_string().trim_end_matches('.')
        ),
        Failed::Insecure(why) => why.clone(),
        Failed::SignIn(said) => format!(
            "{service} didn't accept the password. Use an app password, made for this address. \
             It said: {said}"
        ),
        Failed::Said(said) => format!("{} said: {said}", server.host),
    }
}

/// What a person sends to add an account.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct NewAccount {
    pub address: String,
    pub password: String,
    #[serde(default)]
    pub name: Option<String>,
    /// Where its servers are, if not where Accordion guesses.
    #[serde(default)]
    pub servers: Option<Servers>,
}

impl Store {
    /// `owner`'s accounts elsewhere, in the order they were added.
    pub(crate) async fn linked(&self, owner: UserId) -> Result<Vec<AccountView>, Error> {
        self.db
            .read(move |conn| {
                conn.prepare_cached(&format!(
                    "SELECT {COLUMNS}, added_at, fetched_at, brought, catching_up, too_large, problem,
                            signed_out
                     FROM mail_linked WHERE owner_id = ?1 ORDER BY added_at, address"
                ))?
                .query_map([owner.as_uuid()], |row| {
                    let account = account_from(row)?;
                    Ok(AccountView {
                        id: account.id,
                        provider: provider(account.provider.as_deref()).map(view_of),
                        address: account.address,
                        name: account.name,
                        servers: account.servers,
                        inbox: account.inbox,
                        added_at: row.get(12)?,
                        fetched_at: row.get(13)?,
                        brought: row.get::<_, i64>(14)?.unsigned_abs(),
                        catching_up: row.get(15)?,
                        too_large: row.get::<_, i64>(16)?.unsigned_abs(),
                        problem: row.get(17)?,
                        signed_out: row.get(18)?,
                    })
                })?
                .collect::<Result<_, _>>()
                .map_err(Error::from)
            })
            .await
    }

    /// Adds an account, once both its servers let Accordion in.
    pub(crate) async fn link(
        &self,
        internet: &dyn Internet,
        owner: UserId,
        new: NewAccount,
        hello: &str,
    ) -> Result<LinkedId, AddError> {
        let guessed = guess(internet, &new.address).await?;
        let address = tidy(&new.address)?;
        let servers = checked_servers(new.servers.unwrap_or(guessed.servers))?;
        let name = new
            .name
            .map(|name| name.trim().chars().take(200).collect::<String>())
            .filter(|name| !name.is_empty() && !name.chars().any(char::is_control));
        let (count, taken) = {
            let address = address.clone();
            self.db
                .read(move |conn| {
                    conn.query_row(
                        "SELECT count(*), coalesce(sum(address = ?2), 0) FROM mail_linked
                         WHERE owner_id = ?1",
                        (owner.as_uuid(), address),
                        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)? > 0)),
                    )
                    .map_err(Error::from)
                })
                .await?
        };
        if taken {
            return Err(AddError::Taken);
        }
        if count >= MAX_ACCOUNTS {
            return Err(AddError::TooMany);
        }
        let service = guessed
            .provider
            .as_ref()
            .map_or_else(|| servers.imap_host.clone(), |known| known.name.to_owned());
        check(internet, &servers, &new.password, hello, &service).await?;
        let id = LinkedId::generate();
        let provider = guessed.provider.map(|known| known.id);
        let password = new.password;
        self.db
            .write(move |tx| {
                ensure_account(tx, owner)?;
                let inbox = store::make_inbox(tx, owner, &address)?;
                let added = tx.execute(
                    concat!(
                        "INSERT INTO mail_linked
                             (id, owner_id, address, name, provider, imap_host, imap_port,
                              smtp_host, smtp_port, username, password, inbox_id, added_at,
                              next_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ",
                        sql_now!(),
                        ", ",
                        sql_now!(),
                        ")
                         ON CONFLICT (owner_id, address) DO NOTHING"
                    ),
                    rusqlite::params![
                        id.as_uuid(),
                        owner.as_uuid(),
                        address,
                        name,
                        provider,
                        servers.imap_host,
                        servers.imap_port,
                        servers.smtp_host,
                        servers.smtp_port,
                        servers.username,
                        password,
                        inbox.as_uuid(),
                    ],
                )?;
                if added == 0 {
                    return Err(AddError::Taken);
                }
                store::next_modseq(tx, owner)?;
                Ok(())
            })
            .await?;
        self.fetching.notify_one();
        self.tell(owner);
        Ok(id)
    }

    /// Changes the name mail goes out with, or the password, which is
    /// checked first.
    pub(crate) async fn change_linked(
        &self,
        internet: &dyn Internet,
        owner: UserId,
        id: LinkedId,
        name: Option<Option<String>>,
        password: Option<String>,
        hello: &str,
    ) -> Result<(), AddError> {
        let account = self.account(owner, id).await?.ok_or(AddError::NotFound)?;
        if let Some(password) = &password {
            check(
                internet,
                &account.servers,
                password,
                hello,
                &account.service(),
            )
            .await?;
        }
        let name = name.map(|name| {
            name.map(|name| name.trim().chars().take(200).collect::<String>())
                .filter(|name| !name.is_empty() && !name.chars().any(char::is_control))
        });
        let changed = password.is_some();
        self.db
            .write(move |tx| {
                if let Some(name) = name {
                    tx.execute(
                        "UPDATE mail_linked SET name = ?2 WHERE id = ?1",
                        (id.as_uuid(), name),
                    )?;
                }
                if let Some(password) = password {
                    // It's looked at again straight away.
                    tx.execute(
                        concat!(
                            "UPDATE mail_linked SET password = ?2, problem = NULL, signed_out = 0,
                                 tries = 0, next_at = ",
                            sql_now!(),
                            " WHERE id = ?1"
                        ),
                        (id.as_uuid(), password),
                    )?;
                }
                Ok::<_, Error>(())
            })
            .await?;
        if changed {
            self.fetching.notify_one();
        }
        self.tell(owner);
        Ok(())
    }

    /// Removes an account. What it brought stays, and its Inbox becomes a
    /// label with its name.
    pub(crate) async fn unlink(&self, owner: UserId, id: LinkedId) -> Result<(), AddError> {
        let gone = self
            .db
            .write(move |tx| {
                // Its signature goes with it.
                tx.execute(
                    "DELETE FROM mail_signatures WHERE owner_id = ?1 AND address =
                         (SELECT address FROM mail_linked WHERE id = ?2 AND owner_id = ?1)",
                    (owner.as_uuid(), id.as_uuid()),
                )?;
                let gone = tx.execute(
                    "DELETE FROM mail_linked WHERE id = ?1 AND owner_id = ?2",
                    (id.as_uuid(), owner.as_uuid()),
                )?;
                store::next_modseq(tx, owner)?;
                Ok::<_, Error>(gone)
            })
            .await?;
        if gone == 0 {
            return Err(AddError::NotFound);
        }
        self.tell(owner);
        Ok(())
    }

    /// Has an account looked at now, rather than in a few minutes.
    pub(crate) async fn fetch_now(&self, owner: UserId, id: LinkedId) -> Result<(), AddError> {
        let found = self
            .db
            .write(move |tx| {
                tx.execute(
                    concat!(
                        "UPDATE mail_linked SET next_at = ",
                        sql_now!(),
                        " WHERE id = ?1 AND owner_id = ?2"
                    ),
                    (id.as_uuid(), owner.as_uuid()),
                )
            })
            .await
            .map_err(Error::from)?;
        if found == 0 {
            return Err(AddError::NotFound);
        }
        self.fetching.notify_one();
        Ok(())
    }

    pub(crate) async fn account(
        &self,
        owner: UserId,
        id: LinkedId,
    ) -> Result<Option<Account>, Error> {
        self.db
            .read(move |conn| {
                conn.prepare_cached(&format!(
                    "SELECT {COLUMNS} FROM mail_linked WHERE id = ?1 AND owner_id = ?2"
                ))?
                .query_row((id.as_uuid(), owner.as_uuid()), account_from)
                .optional()
                .map_err(Error::from)
            })
            .await
    }

    /// `owner`'s account with this address, if they have one.
    pub(crate) async fn account_at(
        &self,
        owner: UserId,
        address: &str,
    ) -> Result<Option<Account>, Error> {
        let address = address.trim().to_lowercase();
        self.db
            .read(move |conn| {
                conn.prepare_cached(&format!(
                    "SELECT {COLUMNS} FROM mail_linked WHERE owner_id = ?1 AND address = ?2"
                ))?
                .query_row((owner.as_uuid(), address), account_from)
                .optional()
                .map_err(Error::from)
            })
            .await
    }
}

/// The address of the account each of `ids` came through, for those that
/// came through one that's still here.
pub(crate) async fn came_through(
    db: &accordion_core::db::Database,
    ids: Vec<MessageId>,
) -> Result<HashMap<MessageId, String>, Error> {
    db.read(move |conn| {
        let mut find = conn.prepare_cached(
            "SELECT l.address FROM mail_linked_messages m
             JOIN mail_linked l ON l.id = m.linked_id WHERE m.message_id = ?1",
        )?;
        let mut found = HashMap::new();
        for id in ids {
            if let Some(address) = find
                .query_row([id.as_uuid()], |row| row.get::<_, String>(0))
                .optional()?
            {
                found.insert(id, address);
            }
        }
        Ok(found)
    })
    .await
}

const COLUMNS: &str = "id, owner_id, address, name, provider, imap_host, imap_port, smtp_host,
    smtp_port, username, password, inbox_id";

fn account_from(row: &Row<'_>) -> rusqlite::Result<Account> {
    Ok(Account {
        id: LinkedId(row.get(0)?),
        owner: UserId::from_uuid(row.get(1)?),
        address: row.get(2)?,
        name: row.get(3)?,
        provider: row.get(4)?,
        servers: Servers {
            imap_host: row.get(5)?,
            imap_port: row.get(6)?,
            smtp_host: row.get(7)?,
            smtp_port: row.get(8)?,
            username: row.get(9)?,
        },
        password: row.get(10)?,
        inbox: MailboxId::from_uuid(row.get(11)?),
    })
}

/// The Inboxes of `owner`'s accounts.
pub(crate) fn inboxes(
    conn: &rusqlite::Connection,
    owner: UserId,
) -> Result<BTreeSet<MailboxId>, Error> {
    Ok(conn
        .prepare_cached("SELECT inbox_id FROM mail_linked WHERE owner_id = ?1")?
        .query_map([owner.as_uuid()], |row| {
            Ok(MailboxId::from_uuid(row.get(0)?))
        })?
        .collect::<Result<_, _>>()?)
}

/// Whether a mailbox is one of the accounts' Inboxes.
pub(crate) fn is_inbox(conn: &rusqlite::Connection, id: MailboxId) -> Result<bool, Error> {
    Ok(conn
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM mail_linked WHERE inbox_id = ?1)")?
        .query_row([id.as_uuid()], |row| row.get(0))?)
}

/// The Inbox a message goes back to: its account's, if it came from one
/// that's still here.
pub(crate) fn inbox_of(tx: &Transaction<'_>, id: MessageId) -> Result<Option<MailboxId>, Error> {
    Ok(tx
        .prepare_cached(
            "SELECT l.inbox_id FROM mail_linked_messages m JOIN mail_linked l ON l.id = m.linked_id
             WHERE m.message_id = ?1",
        )?
        .query_row([id.as_uuid()], |row| Ok(MailboxId::from_uuid(row.get(0)?)))
        .optional()?)
}

/// Notes a message sent from an account's address, so it isn't brought
/// back from the account's Sent folder.
pub(crate) fn note_sent(
    tx: &Transaction<'_>,
    owner: UserId,
    address: &str,
    message_id: &str,
) -> Result<(), Error> {
    tx.prepare_cached(
        "INSERT OR IGNORE INTO mail_imported (owner_id, source, key) VALUES (?1, ?2, ?3)",
    )?
    .execute((owner.as_uuid(), IMAP, sent_key(address, message_id)))?;
    Ok(())
}

/// How a message is known at an address by its Message-ID.
fn sent_key(address: &str, message_id: &str) -> String {
    hex(&Sha256::new()
        .chain_update(address.to_lowercase().as_bytes())
        .chain_update(b"\n")
        .chain_update(message_id.as_bytes())
        .finalize())
}

/// How a message without a Message-ID is known: where it is.
fn place_key(address: &str, folder: &str, uid_validity: u32, uid: u32) -> String {
    hex(&Sha256::new()
        .chain_update(address.to_lowercase().as_bytes())
        .chain_update(b"\n")
        .chain_update(folder.as_bytes())
        .chain_update(format!("\n{uid_validity}\n{uid}").as_bytes())
        .finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Adds a message sent from an account to its Sent folder, for a service
/// that doesn't keep a copy of what it sends, as Gmail does.
pub(crate) async fn file_sent(internet: &dyn Internet, account: &Account, message: &[u8]) {
    if account.is_gmail() {
        return;
    }
    let filed = async {
        let mut session = Session::open(
            internet,
            &account.imap(),
            &account.servers.username,
            &account.password,
        )
        .await?;
        let folders = session.folders().await?;
        let sent = folders
            .iter()
            .find(|folder| folder.has("\\sent"))
            .or_else(|| {
                folders
                    .iter()
                    .find(|folder| place_of(folder) == Some(Place::Sent))
            });
        if let Some(sent) = sent {
            session.append(&sent.name, message).await?;
        }
        session.close().await;
        Ok::<_, Failed>(())
    };
    if let Err(err) = filed.await {
        tracing::info!(%err, account = %account.id, "couldn't add a sent message to an account's Sent folder");
    }
}

/// Where a folder's mail goes here.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Place {
    Inbox,
    Sent,
    Archive,
    Label(String),
    /// Gmail's All Mail, whose labels say.
    Gmail,
}

/// Where a folder's mail goes here, or `None` for one whose mail isn't
/// brought: drafts, spam, trash, and folders that only gather others.
fn place_of(folder: &Folder) -> Option<Place> {
    if folder.has("\\noselect") || folder.has("\\nonexistent") {
        return None;
    }
    if folder.name.eq_ignore_ascii_case("INBOX") {
        return Some(Place::Inbox);
    }
    for (flag, place) in [
        ("\\sent", Some(Place::Sent)),
        ("\\archive", Some(Place::Archive)),
        ("\\drafts", None),
        ("\\junk", None),
        ("\\trash", None),
        ("\\all", None),
        ("\\flagged", None),
        ("\\important", None),
    ] {
        if folder.has(flag) {
            return place;
        }
    }
    // Servers without special-use flags.
    let shown = folder.shown();
    let last = shown.rsplit('/').next().unwrap_or(&shown).to_lowercase();
    match last.as_str() {
        "sent" | "sent items" | "sent messages" | "sent mail" => Some(Place::Sent),
        "archive" | "archives" => Some(Place::Archive),
        "drafts" | "draft" | "junk" | "spam" | "bulk" | "bulk mail" | "trash" | "deleted"
        | "deleted items" | "deleted messages" | "outbox" | "templates" => None,
        _ => Some(Place::Label(shown)),
    }
}

/// The folders whose mail is brought, the Inbox first, then Sent.
fn chosen(folders: Vec<Folder>, gmail: bool) -> Vec<(Folder, Place)> {
    if gmail && let Some(all) = folders.iter().find(|folder| folder.has("\\all")) {
        return vec![(all.clone(), Place::Gmail)];
    }
    let mut chosen: Vec<(Folder, Place)> = folders
        .into_iter()
        .filter_map(|folder| place_of(&folder).map(|place| (folder, place)))
        .collect();
    chosen.sort_by_key(|(folder, place)| {
        let rank = match place {
            Place::Inbox => 0,
            Place::Sent => 1,
            Place::Archive => 2,
            Place::Label(_) | Place::Gmail => 3,
        };
        (rank, folder.name.to_lowercase())
    });
    chosen
}

/// How far a folder has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Progress {
    uid_validity: u32,
    top: u32,
    bottom: u32,
}

/// Why a look at an account stopped.
enum Stopped {
    Imap(Failed),
    Store(Error),
}

impl From<Failed> for Stopped {
    fn from(failed: Failed) -> Self {
        Self::Imap(failed)
    }
}

impl From<Error> for Stopped {
    fn from(err: Error) -> Self {
        Self::Store(err)
    }
}

/// Brings each account's mail, until Mail stops.
pub(crate) struct Fetcher {
    store: Store,
    internet: Arc<dyn Internet>,
}

impl Fetcher {
    pub(crate) fn new(store: Store, services: &Services) -> Self {
        Self {
            store,
            internet: services.internet.clone(),
        }
    }

    pub(crate) async fn run(self, stopping: Stopping) {
        let fetcher = Arc::new(self);
        let mut stopping = std::pin::pin!(stopping.wait());
        let mut looks: JoinSet<LinkedId> = JoinSet::new();
        let mut going: BTreeSet<LinkedId> = BTreeSet::new();
        loop {
            let pause = match fetcher.due(&going).await {
                Ok((due, next)) => {
                    for (account, due_at) in due {
                        if looks.len() >= AT_ONCE {
                            break;
                        }
                        going.insert(account.id);
                        let fetcher = Arc::clone(&fetcher);
                        looks.spawn(async move {
                            let id = account.id;
                            fetcher.look(account, due_at).await;
                            id
                        });
                    }
                    next.unwrap_or(LONGEST).min(LONGEST)
                }
                Err(err) => {
                    tracing::warn!(%err, "couldn't find the accounts to fetch mail from");
                    RETRY
                }
            };
            tokio::select! {
                () = fetcher.store.fetching.notified() => {}
                () = tokio::time::sleep(pause) => {}
                Some(done) = looks.join_next() => match done {
                    Ok(id) => {
                        going.remove(&id);
                    }
                    Err(err) => {
                        tracing::error!(%err, "fetching mail from an account stopped short");
                        while looks.join_next().await.is_some() {}
                        going.clear();
                    }
                },
                () = &mut stopping => break,
            }
        }
        // What isn't done is brought when Mail starts again.
        looks.abort_all();
    }

    /// The accounts due a look, apart from `going`, each with when it was
    /// due, and how long until the next one is.
    async fn due(
        &self,
        going: &BTreeSet<LinkedId>,
    ) -> Result<(Vec<(Account, String)>, Option<Duration>), Error> {
        let (due, next): (Vec<(Account, String)>, Option<f64>) = self
            .store
            .db
            .read(|conn| {
                let due = conn
                    .prepare_cached(&format!(
                        "SELECT {COLUMNS}, next_at FROM mail_linked
                         WHERE next_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now') ORDER BY next_at"
                    ))?
                    .query_map([], |row| Ok((account_from(row)?, row.get(12)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                let next = conn
                    .prepare_cached(
                        "SELECT (julianday(min(next_at)) - julianday('now')) * 86400
                         FROM mail_linked WHERE next_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
                    )?
                    .query_row([], |row| row.get(0))?;
                Ok::<_, Error>((due, next))
            })
            .await?;
        let due: Vec<(Account, String)> = due
            .into_iter()
            .filter(|(account, _)| !going.contains(&account.id))
            .collect();
        let next = next.map(|seconds| Duration::from_secs_f64(seconds.max(0.1)));
        let next = if due.is_empty() { next } else { Some(RETRY) };
        Ok((due, next))
    }

    /// Looks at one account, and notes how it went. One asked for again
    /// meanwhile, such as with Check now, is looked at again at once.
    async fn look(&self, account: Account, due_at: String) {
        let outcome = self.round(&account).await;
        let id = account.id;
        let noted = match outcome {
            Ok(more) => {
                let wait = if more { Duration::ZERO } else { EVERY };
                self.store
                    .db
                    .write(move |tx| {
                        tx.execute(
                            concat!(
                                "UPDATE mail_linked SET problem = NULL, signed_out = 0, tries = 0,
                                     fetched_at = ",
                                sql_now!(),
                                ", next_at = CASE WHEN next_at = ?3
                                     THEN strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2) ELSE next_at END
                                 WHERE id = ?1"
                            ),
                            (
                                id.as_uuid(),
                                format!("+{} seconds", wait.as_secs()),
                                &due_at,
                            ),
                        )
                    })
                    .await
            }
            Err(stopped) => {
                let (problem, signed_out) = match &stopped {
                    Stopped::Imap(failed) => (
                        in_words(failed, &account.imap(), &account.service()),
                        matches!(failed, Failed::SignIn(_)),
                    ),
                    Stopped::Store(Error::Storage(err)) => (err.to_string(), false),
                    Stopped::Store(err) => {
                        tracing::warn!(%err, account = %id, "couldn't keep mail from an account");
                        (
                            "Accordion couldn't keep the mail. It tries again soon.".to_owned(),
                            false,
                        )
                    }
                };
                self.store
                    .db
                    .write(move |tx| {
                        let tries: u32 = tx.query_row(
                            "SELECT tries FROM mail_linked WHERE id = ?1",
                            [id.as_uuid()],
                            |row| row.get(0),
                        )?;
                        let minutes = WAITS[(tries as usize).min(WAITS.len() - 1)];
                        tx.execute(
                            "UPDATE mail_linked SET problem = ?2, signed_out = ?3,
                                 tries = tries + 1,
                                 next_at = CASE WHEN next_at = ?5
                                     THEN strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?4)
                                     ELSE next_at END
                             WHERE id = ?1",
                            (
                                id.as_uuid(),
                                problem,
                                signed_out,
                                format!("+{minutes} minutes"),
                                &due_at,
                            ),
                        )
                    })
                    .await
            }
        };
        if let Err(err) = noted {
            tracing::warn!(%err, account = %id, "couldn't note how fetching mail went");
        }
        self.store.hint(LINKED_HINT, account.owner);
    }

    /// Brings an account's new mail, then mail that was already there,
    /// newest first, for a while. Returns whether some is still to come.
    async fn round(&self, account: &Account) -> Result<bool, Stopped> {
        let mut session = Session::open(
            self.internet.as_ref(),
            &account.imap(),
            &account.servers.username,
            &account.password,
        )
        .await?;
        let gmail = session.is_gmail();
        if gmail && !account.is_gmail() {
            // A Google Workspace account: Gmail, under another domain.
            let id = account.id;
            self.store
                .db
                .write(move |tx| {
                    tx.execute(
                        "UPDATE mail_linked SET provider = 'gmail' WHERE id = ?1",
                        [id.as_uuid()],
                    )
                })
                .await
                .map_err(Error::from)?;
        }
        let folders = chosen(session.folders().await?, gmail);
        let deadline = Instant::now() + ROUND;
        let mut progress = HashMap::new();

        // New mail, in every folder.
        for (folder, place) in &folders {
            let opened = session.open_folder(&folder.name).await?;
            let known = self.progress(account.id, &folder.name).await?;
            let now = match known {
                Some(known) if known.uid_validity == opened.uid_validity => known,
                // New to Accordion, or the server started its numbers again:
                // everything there is already there, and comes newest first.
                _ => {
                    let next = match opened.uid_next {
                        Some(next) => next,
                        None => {
                            let uids = session.uids(1, None).await?;
                            uids.last().map_or(1, |uid| uid + 1)
                        }
                    };
                    let fresh = Progress {
                        uid_validity: opened.uid_validity,
                        top: next.saturating_sub(1),
                        bottom: next,
                    };
                    self.save_progress(account.id, &folder.name, fresh).await?;
                    fresh
                }
            };
            let new = session.uids(now.top.saturating_add(1), None).await?;
            let mut top = now.top;
            for uids in new.chunks(ASK) {
                let last = *uids.last().expect("chunks aren't empty");
                let bringing = Bringing {
                    account,
                    folder,
                    place,
                    new: true,
                    progress: Progress { top: last, ..now },
                };
                self.bring(&mut session, &bringing, uids).await?;
                top = last;
            }
            progress.insert(folder.name.clone(), Progress { top, ..now });
        }

        // Mail that was already there.
        let mut more = false;
        for (folder, place) in &folders {
            let Some(&now) = progress.get(&folder.name) else {
                continue;
            };
            if now.bottom <= 1 {
                continue;
            }
            if Instant::now() >= deadline {
                more = true;
                break;
            }
            session.open_folder(&folder.name).await?;
            let mut older = session.uids(1, Some(now.bottom - 1)).await?;
            older.reverse();
            let mut bottom = now.bottom;
            for uids in older.chunks(ASK) {
                if Instant::now() >= deadline {
                    more = true;
                    break;
                }
                let lowest = *uids.last().expect("chunks aren't empty");
                let bringing = Bringing {
                    account,
                    folder,
                    place,
                    new: false,
                    progress: Progress {
                        bottom: lowest,
                        ..now
                    },
                };
                self.bring(&mut session, &bringing, uids).await?;
                bottom = lowest;
            }
            if !more {
                // Nothing older is left in this folder.
                bottom = 1;
                let done = Progress { bottom, ..now };
                self.save_progress(account.id, &folder.name, done).await?;
            }
            progress.insert(folder.name.clone(), Progress { bottom, ..now });
        }
        session.close().await;
        if !more {
            let id = account.id;
            self.store
                .db
                .write(move |tx| {
                    tx.execute(
                        "UPDATE mail_linked SET catching_up = 0 WHERE id = ?1",
                        [id.as_uuid()],
                    )
                })
                .await
                .map_err(Error::from)?;
        }
        Ok(more)
    }

    async fn progress(&self, id: LinkedId, folder: &str) -> Result<Option<Progress>, Error> {
        let folder = folder.to_owned();
        self.store
            .db
            .read(move |conn| {
                conn.query_row(
                    "SELECT uid_validity, top, bottom FROM mail_linked_folders
                     WHERE linked_id = ?1 AND name = ?2",
                    (id.as_uuid(), folder),
                    |row| {
                        Ok(Progress {
                            uid_validity: row.get(0)?,
                            top: row.get(1)?,
                            bottom: row.get(2)?,
                        })
                    },
                )
                .optional()
                .map_err(Error::from)
            })
            .await
    }

    async fn save_progress(&self, id: LinkedId, folder: &str, at: Progress) -> Result<(), Error> {
        let folder = folder.to_owned();
        self.store
            .db
            .write(move |tx| save_progress(tx, id, &folder, at))
            .await
    }

    /// Brings some of a folder's messages, and notes how far it came, all
    /// in one transaction.
    async fn bring(
        &self,
        session: &mut Session,
        bringing: &Bringing<'_>,
        uids: &[u32],
    ) -> Result<(), Stopped> {
        let account = bringing.account;
        let abouts = session.about(uids).await?;
        // How each is known, and which are here already.
        let mut wanted: Vec<(About, String, &'static str)> = Vec::new();
        let mut too_large = 0u64;
        for about in abouts {
            if about.has("\\deleted") {
                continue;
            }
            if let Some(gmail) = &about.gmail
                && gmail
                    .labels
                    .iter()
                    .any(|label| label.eq_ignore_ascii_case(DRAFT_LABEL))
            {
                continue;
            }
            if about.size > MAX_MESSAGE {
                too_large += 1;
                continue;
            }
            let (source, key) = match &about.gmail {
                Some(gmail) => (GMAIL, gmail.id.clone()),
                None => (
                    IMAP,
                    match &about.message_id {
                        Some(id) => sent_key(&account.address, id),
                        None => place_key(
                            &account.address,
                            &bringing.folder.name,
                            bringing.progress.uid_validity,
                            about.uid,
                        ),
                    },
                ),
            };
            wanted.push((about, key, source));
        }
        let owner = account.owner;
        let address = account.address.clone();
        let asked: Vec<(String, &'static str, Option<String>)> = wanted
            .iter()
            .map(|(about, key, source)| (key.clone(), *source, about.message_id.clone()))
            .collect();
        let here: BTreeSet<String> = self
            .store
            .db
            .read(move |conn| {
                let mut find = conn.prepare_cached(
                    "SELECT 1 FROM mail_imported WHERE owner_id = ?1 AND source = ?2 AND key = ?3",
                )?;
                let mut here = BTreeSet::new();
                for (key, source, message_id) in asked {
                    // Gmail's copy of what the person sent from here.
                    let sent = message_id.filter(|_| source == GMAIL).is_some_and(|id| {
                        find.exists((owner.as_uuid(), IMAP, sent_key(&address, &id)))
                            .unwrap_or(false)
                    });
                    if sent || find.exists((owner.as_uuid(), source, &key))? {
                        here.insert(key);
                    }
                }
                Ok::<_, Error>(here)
            })
            .await?;
        wanted.retain(|(_, key, _)| !here.contains(key));
        // A server may list a message twice.
        let mut seen = BTreeSet::new();
        wanted.retain(|(_, key, _)| seen.insert(key.clone()));

        let mut start = 0;
        while start < wanted.len() {
            let mut end = start;
            let mut size = 0;
            while end < wanted.len()
                && end - start < FETCH_MESSAGES
                && (end == start || size + wanted[end].0.size <= FETCH_BYTES)
            {
                size += wanted[end].0.size;
                end += 1;
            }
            let some = &wanted[start..end];
            let uids: Vec<u32> = some.iter().map(|(about, _, _)| about.uid).collect();
            let fetched: HashMap<u32, Vec<u8>> =
                session.messages(&uids, size).await?.into_iter().collect();
            let last = end == wanted.len();
            self.keep(
                bringing,
                some,
                fetched,
                if last { too_large } else { 0 },
                last,
            )
            .await?;
            start = end;
        }
        if wanted.is_empty() {
            let (id, folder, at) = (account.id, bringing.folder.name.clone(), bringing.progress);
            self.store
                .db
                .write(move |tx| {
                    save_progress(tx, id, &folder, at)?;
                    if too_large > 0 {
                        tx.execute(
                            "UPDATE mail_linked SET too_large = too_large + ?2 WHERE id = ?1",
                            (id.as_uuid(), too_large as i64),
                        )?;
                    }
                    Ok::<_, Error>(())
                })
                .await?;
        }
        Ok(())
    }

    /// Keeps fetched messages, and, with the last of a batch, how far the
    /// folder has come.
    async fn keep(
        &self,
        bringing: &Bringing<'_>,
        some: &[(About, String, &'static str)],
        mut fetched: HashMap<u32, Vec<u8>>,
        too_large: u64,
        last: bool,
    ) -> Result<(), Error> {
        let account = bringing.account;
        let mut contents = Vec::new();
        let mut about = Vec::new();
        for (one, key, source) in some {
            // One deleted there meanwhile.
            let Some(message) = fetched.remove(&one.uid) else {
                continue;
            };
            let id = MessageId::generate();
            contents.push((id.to_string(), message));
            about.push((id, one.clone(), key.clone(), *source));
        }
        let owner = account.owner;
        if about.is_empty() {
            let (id, folder, at) = (account.id, bringing.folder.name.clone(), bringing.progress);
            return self
                .store
                .db
                .write(move |tx| {
                    if last {
                        save_progress(tx, id, &folder, at)?;
                    }
                    tx.execute(
                        "UPDATE mail_linked SET too_large = too_large + ?2 WHERE id = ?1",
                        (id.as_uuid(), too_large as i64),
                    )?;
                    Ok(())
                })
                .await;
        }
        let (linked, inbox, folder, place) = (
            account.id,
            account.inbox,
            bringing.folder.name.clone(),
            bringing.place.clone(),
        );
        let (new, at) = (bringing.new, bringing.progress);
        let count = about.len() as i64;
        self.store
            .storage
            .store_many_for(owner, OWNER, contents, move |tx, blobs| {
                ensure_account(tx, owner)?;
                let mut labels = HashMap::new();
                for ((id, one, key, source), blob) in about.into_iter().zip(blobs) {
                    let fetched = Fetched {
                        id,
                        about: &one,
                        key: &key,
                        source,
                        place: &place,
                        linked,
                        inbox,
                        new,
                    };
                    keep_one(tx, owner, &fetched, blob, &mut labels)?;
                }
                if last {
                    save_progress(tx, linked, &folder, at)?;
                }
                tx.execute(
                    "UPDATE mail_linked SET brought = brought + ?2, too_large = too_large + ?3
                     WHERE id = ?1",
                    (linked.as_uuid(), count, too_large as i64),
                )?;
                Ok::<_, Error>(())
            })
            .await?;
        self.store.unread.notify_one();
        self.store.tell(owner);
        Ok(())
    }
}

/// What's being brought from one folder.
struct Bringing<'a> {
    account: &'a Account,
    folder: &'a Folder,
    place: &'a Place,
    /// Whether it arrived since Accordion first looked.
    new: bool,
    /// How far the folder will have come once it's kept.
    progress: Progress,
}

fn save_progress(
    tx: &Transaction<'_>,
    id: LinkedId,
    folder: &str,
    at: Progress,
) -> Result<(), Error> {
    tx.prepare_cached(
        "INSERT INTO mail_linked_folders (linked_id, name, uid_validity, top, bottom)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (linked_id, name) DO UPDATE
         SET uid_validity = excluded.uid_validity, top = excluded.top, bottom = excluded.bottom",
    )?
    .execute((id.as_uuid(), folder, at.uid_validity, at.top, at.bottom))?;
    Ok(())
}

/// The kind of live hint a change to someone's accounts sends them.
const LINKED_HINT: &str = "mail.accounts";

/// One fetched message, and where it goes.
struct Fetched<'a> {
    id: MessageId,
    about: &'a About,
    key: &'a str,
    source: &'static str,
    place: &'a Place,
    linked: LinkedId,
    inbox: MailboxId,
    new: bool,
}

/// Keeps one fetched message, in the transaction that keeps its contents.
fn keep_one(
    tx: &Transaction<'_>,
    owner: UserId,
    fetched: &Fetched<'_>,
    blob: accordion_core::storage::Blob,
    labels: &mut HashMap<String, Option<MailboxId>>,
) -> Result<(), Error> {
    let about = fetched.about;
    let thread = match &about.gmail {
        Some(gmail) if !gmail.thread.is_empty() => gmail_thread(owner, &gmail.thread),
        _ => ThreadId::generate(),
    };
    let received = about
        .received
        .and_then(|at| u64::try_from(at).ok())
        .map(|at| UNIX_EPOCH + Duration::from_secs(at))
        .unwrap_or_else(SystemTime::now);
    insert(
        tx,
        owner,
        Insert {
            id: fetched.id,
            thread,
            blob,
            received: Some(received),
        },
    )?;
    let mut label = |tx: &Transaction<'_>, name: &str| -> Result<Option<MailboxId>, Error> {
        let key = name.to_lowercase();
        if let Some(id) = labels.get(&key) {
            return Ok(*id);
        }
        let id = label_named(tx, owner, name)?;
        labels.insert(key, id);
        Ok(id)
    };
    let mut boxes = BTreeSet::new();
    let mut starred = about.has("\\flagged");
    match fetched.place {
        Place::Inbox => {
            boxes.insert(fetched.inbox);
        }
        Place::Sent => {
            boxes.insert(role_id(tx, owner, Role::Sent)?);
        }
        Place::Archive => {}
        Place::Label(name) => {
            if let Some(id) = label(tx, name)? {
                boxes.insert(id);
            }
        }
        Place::Gmail => {
            for name in about.gmail.iter().flat_map(|gmail| &gmail.labels) {
                match name.to_lowercase().as_str() {
                    "\\inbox" | "inbox" => {
                        boxes.insert(fetched.inbox);
                    }
                    "\\sent" => {
                        boxes.insert(role_id(tx, owner, Role::Sent)?);
                    }
                    "\\starred" => starred = true,
                    lower if lower.starts_with('\\') => {}
                    lower if Role::ALL.iter().any(|role| role.as_str() == lower) => {
                        if let Some(id) = label(tx, &format!("{name} (Gmail)"))? {
                            boxes.insert(id);
                        }
                    }
                    _ => {
                        if let Some(id) = label(tx, name)? {
                            boxes.insert(id);
                        }
                    }
                }
            }
        }
    }
    // Out of the Inbox is in Archive, but what the person sent stays only
    // in Sent, as Mail keeps it.
    let sent = role_id(tx, owner, Role::Sent)?;
    if !boxes.contains(&fetched.inbox) && !boxes.contains(&sent) {
        boxes.insert(role_id(tx, owner, Role::Archive)?);
    }
    let seen = about.has("\\seen");
    set_flag(tx, fetched.id, Flag::Seen, seen)?;
    if starred {
        set_flag(tx, fetched.id, Flag::Starred, true)?;
    }
    if about.has("\\answered") {
        set_flag(tx, fetched.id, Flag::Answered, true)?;
    }
    arrange(tx, owner, fetched.id, &boxes, &BTreeSet::new())?;
    tx.prepare_cached("INSERT INTO mail_linked_messages (message_id, linked_id) VALUES (?1, ?2)")?
        .execute((fetched.id.as_uuid(), fetched.linked.as_uuid()))?;
    tx.prepare_cached(
        "INSERT OR IGNORE INTO mail_imported (owner_id, source, key) VALUES (?1, ?2, ?3)",
    )?
    .execute((owner.as_uuid(), fetched.source, fetched.key))?;
    // Only mail that came since the account was added runs through rules.
    if fetched.new {
        crate::rules::arrived(
            tx,
            owner,
            fetched.id,
            !seen && boxes.contains(&fetched.inbox),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str, flags: &[&str]) -> Folder {
        Folder {
            name: name.to_owned(),
            delimiter: Some('/'),
            flags: flags.iter().map(|flag| (*flag).to_owned()).collect(),
        }
    }

    #[test]
    fn brings_the_folders_that_hold_mail() {
        let folders = vec![
            folder("Receipts", &[]),
            folder("Sent Items", &[]),
            folder("Junk", &["\\junk"]),
            folder("INBOX", &[]),
            folder("Old/Bills", &[]),
            folder("Drafts", &[]),
            folder("Projects", &["\\noselect"]),
            folder("Gesendet", &["\\sent"]),
        ];
        let chosen: Vec<(String, Place)> = chosen(folders, false)
            .into_iter()
            .map(|(folder, place)| (folder.name, place))
            .collect();
        assert_eq!(
            chosen,
            [
                ("INBOX".to_owned(), Place::Inbox),
                ("Gesendet".to_owned(), Place::Sent),
                ("Sent Items".to_owned(), Place::Sent),
                ("Old/Bills".to_owned(), Place::Label("Old/Bills".to_owned())),
                ("Receipts".to_owned(), Place::Label("Receipts".to_owned())),
            ]
        );
    }

    #[test]
    fn brings_only_all_mail_from_gmail() {
        let folders = vec![
            folder("INBOX", &[]),
            folder("[Gmail]/All Mail", &["\\all", "\\hasnochildren"]),
            folder("[Gmail]/Sent Mail", &["\\sent"]),
        ];
        let chosen = chosen(folders, true);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].1, Place::Gmail);
    }

    #[test]
    fn knows_messages_by_address_and_message_id() {
        assert_eq!(
            sent_key("Sam@Example.com", "a@b"),
            sent_key("sam@example.com", "a@b")
        );
        assert_ne!(
            sent_key("sam@example.com", "a@b"),
            sent_key("kim@example.com", "a@b")
        );
        assert_ne!(
            place_key("sam@example.com", "INBOX", 1, 2),
            place_key("sam@example.com", "INBOX", 2, 2)
        );
    }

    #[test]
    fn tidies_addresses() {
        assert_eq!(
            tidy(" Sam@Example.COM ").ok().as_deref(),
            Some("sam@example.com")
        );
        assert!(tidy("sam").is_err());
        assert!(tidy("sam@localhost").is_err());
        assert!(tidy("@example.com").is_err());
    }
}
