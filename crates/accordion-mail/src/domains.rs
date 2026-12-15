//! Domains people send mail from, such as `example.com`, and the records
//! that say their mail comes from this server (decision 44).
//!
//! Three TXT records let other servers trust a domain's mail:
//!
//! - **SPF,** at the domain, names the servers that send for it. A domain
//!   has only one, so Accordion adds itself to the one that's there.
//! - **DKIM,** at `{selector}._domainkey`, has the key that checks this
//!   server's signatures.
//! - **DMARC,** at `_dmarc`, says what to do with mail that fails both. One
//!   that's there stays as it is.
//!
//! Where the server's DNS host has the domain, Accordion changes the
//! records itself. Elsewhere, an admin copies them.

use accordion_core::db::rusqlite::{self, OptionalExtension, Row, Transaction};
use accordion_core::db::{Database, Migration};
use accordion_core::sql_now;
use accordion_module::Internet;
use accordion_module::internet::{LookupError, MailServer, RecordsError};
use serde::{Deserialize, Serialize};

use crate::sign::DomainKey;
use crate::store::Error;

pub(crate) const MIGRATION: Migration = Migration {
    version: 8,
    name: "Send mail outside the server",
    sql: "
        -- Domains mail is sent from.
        CREATE TABLE mail_domains (
            name TEXT PRIMARY KEY,
            added_at TEXT NOT NULL,
            -- Whether people have addresses at it. Until then, it's being
            -- set up.
            turned_on INTEGER NOT NULL DEFAULT 0 CHECK (turned_on IN (0, 1)),
            -- The one new messages come from.
            main INTEGER NOT NULL DEFAULT 0 CHECK (main IN (0, 1)),
            -- What its messages are signed with: the name the public key is
            -- published under, the private key (PKCS#8), and the public one.
            selector TEXT NOT NULL,
            private_key BLOB NOT NULL,
            public_key TEXT NOT NULL,
            -- The records Accordion made itself, as JSON, to take out again
            -- with the domain.
            made TEXT NOT NULL DEFAULT '{}',
            last_sent_at TEXT
        ) STRICT, WITHOUT ROWID;
        CREATE UNIQUE INDEX mail_domains_main ON mail_domains (main) WHERE main = 1;

        -- Who has each address at a domain.
        CREATE TABLE mail_addresses (
            domain TEXT NOT NULL REFERENCES mail_domains (name) ON DELETE CASCADE,
            -- What comes before the @, in lowercase.
            name TEXT NOT NULL,
            person BLOB NOT NULL CHECK (length(person) = 16),
            -- Whether it's the one their messages come from. The ones they
            -- had before still reach them.
            current INTEGER NOT NULL CHECK (current IN (0, 1)),
            PRIMARY KEY (domain, name)
        ) STRICT, WITHOUT ROWID;
        CREATE UNIQUE INDEX mail_addresses_current ON mail_addresses (domain, person)
            WHERE current = 1;

        -- Sent messages on their way to other servers, with a row for each
        -- address. It goes when the address's server takes the message.
        CREATE TABLE mail_outside (
            id BLOB PRIMARY KEY CHECK (length(id) = 16),
            -- The sender's message. Deleting it for good stops the rest.
            message_id BLOB NOT NULL REFERENCES mail_messages (id) ON DELETE CASCADE,
            -- The address it's from, whose domain signs it.
            sender TEXT NOT NULL,
            name TEXT,
            address TEXT NOT NULL,
            -- The address's domain, as DNS has it.
            domain TEXT NOT NULL,
            queued_at TEXT NOT NULL,
            next_at TEXT NOT NULL,
            tries INTEGER NOT NULL DEFAULT 0,
            -- Why the last try failed, as the queue keeps it.
            why TEXT
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_outside_next ON mail_outside (next_at);
        CREATE INDEX mail_outside_message ON mail_outside (message_id);

        -- People outside that someone has written to, to suggest again.
        CREATE TABLE mail_known (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            -- In lowercase.
            address TEXT NOT NULL,
            name TEXT,
            last_at TEXT NOT NULL,
            PRIMARY KEY (owner_id, address)
        ) STRICT, WITHOUT ROWID;
    ",
};

/// A domain mail is sent from.
#[derive(Clone)]
pub(crate) struct Domain {
    pub name: String,
    pub on: bool,
    pub main: bool,
    pub key: DomainKey,
    pub last_sent_at: Option<String>,
    /// Since when its MX records send its mail here.
    pub receiving_at: Option<String>,
    /// The MX records it had before, to put back.
    pub mail_servers_before: Vec<(u16, String)>,
    made: Made,
}

/// The records Accordion made itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Made {
    /// The whole SPF record, rather than its part in one that was there.
    spf: bool,
    dmarc: bool,
}

/// `name` as DNS has it, such as `xn--caf-dma.example` for `café.example`,
/// or `None` if it isn't a domain.
pub(crate) fn plain_domain(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.').to_lowercase();
    let plain = idna::domain_to_ascii_strict(&name).ok()?;
    let fits = plain.len() <= 253
        && plain.contains('.')
        && plain.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !part.starts_with('-')
                && !part.ends_with('-')
        })
        // An IP address isn't one.
        && !plain
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()));
    fits.then_some(plain)
}

fn domain_from(row: &Row<'_>) -> rusqlite::Result<Domain> {
    let made: String = row.get(6)?;
    Ok(Domain {
        name: row.get(0)?,
        on: row.get(1)?,
        main: row.get(2)?,
        key: DomainKey {
            selector: row.get(3)?,
            private: row.get(4)?,
            public: row.get(5)?,
        },
        made: serde_json::from_str(&made).unwrap_or_default(),
        last_sent_at: row.get(7)?,
        receiving_at: row.get(8)?,
        mail_servers_before: row
            .get::<_, Option<String>>(9)?
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default(),
    })
}

const COLUMNS: &str = "name, turned_on, main, selector, private_key, public_key, made, \
                       last_sent_at, receiving_at, mail_servers_before";

/// Every domain, the main one first.
pub(crate) async fn all(db: &Database) -> Result<Vec<Domain>, Error> {
    db.read(|conn| {
        conn.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM mail_domains ORDER BY main DESC, name"
        ))?
        .query_map([], domain_from)?
        .collect::<Result<_, _>>()
        .map_err(Error::from)
    })
    .await
}

pub(crate) async fn find(db: &Database, name: &str) -> Result<Option<Domain>, Error> {
    let name = name.to_owned();
    db.read(move |conn| {
        conn.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM mail_domains WHERE name = ?1"
        ))?
        .query_row([name], domain_from)
        .optional()
        .map_err(Error::from)
    })
    .await
}

pub(crate) async fn add(db: &Database, name: &str, key: DomainKey) -> Result<(), Error> {
    let name = name.to_owned();
    db.write(move |tx| {
        let added = tx.execute(
            concat!(
                "INSERT INTO mail_domains (name, added_at, selector, private_key, public_key)
                 VALUES (?1, ",
                sql_now!(),
                ", ?2, ?3, ?4) ON CONFLICT DO NOTHING"
            ),
            (&name, &key.selector, &key.private, &key.public),
        )?;
        match added {
            0 => Err(Error::DomainTaken),
            _ => Ok(()),
        }
    })
    .await
}

/// How many addresses messages from a domain are waiting to reach.
pub(crate) async fn waiting(db: &Database, name: &str) -> Result<u64, Error> {
    let name = name.to_owned();
    db.read(move |conn| {
        conn.prepare_cached(
            "SELECT count(*) FROM mail_outside WHERE substr(sender, instr(sender, '@') + 1) = ?1",
        )?
        .query_row([name], |row| row.get::<_, i64>(0))
        .map(i64::unsigned_abs)
        .map_err(Error::from)
    })
    .await
}

/// Forgets a domain, with its key and addresses. If it was the main one,
/// another that's on takes its place.
pub(crate) async fn remove(db: &Database, name: &str) -> Result<(), Error> {
    let name = name.to_owned();
    db.write(move |tx| {
        tx.execute("DELETE FROM mail_domains WHERE name = ?1", [&name])?;
        choose_main(tx)
    })
    .await
    .map_err(Error::from)
}

/// Turns a domain on. The first is the main one.
pub(crate) fn turn_on(tx: &Transaction<'_>, name: &str) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE mail_domains SET turned_on = 1 WHERE name = ?1",
        [name],
    )?;
    choose_main(tx)
}

fn choose_main(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE mail_domains SET main = 1
         WHERE NOT EXISTS (SELECT 1 FROM mail_domains WHERE main = 1)
             AND name = (SELECT name FROM mail_domains WHERE turned_on = 1
                         ORDER BY added_at, name LIMIT 1)",
        [],
    )?;
    Ok(())
}

/// Has new messages come from `name`. Returns false if it isn't on.
pub(crate) async fn make_main(db: &Database, name: &str) -> Result<bool, Error> {
    let name = name.to_owned();
    db.write(move |tx| {
        let on: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM mail_domains WHERE name = ?1 AND turned_on = 1)",
            [&name],
            |row| row.get(0),
        )?;
        if on {
            tx.execute("UPDATE mail_domains SET main = 0 WHERE main = 1", [])?;
            tx.execute("UPDATE mail_domains SET main = 1 WHERE name = ?1", [&name])?;
        }
        Ok(on)
    })
    .await
    .map_err(|err: accordion_core::db::Error| Error::from(err))
}

/// Notes that a domain's mail comes here now, with the MX records it had
/// before, or that it doesn't.
pub(crate) async fn set_receiving(
    db: &Database,
    name: &str,
    before: Option<Vec<(u16, String)>>,
) -> Result<(), Error> {
    let name = name.to_owned();
    let before = before.map(|before| serde_json::to_string(&before).unwrap_or_default());
    db.write(move |tx| match before {
        Some(before) => tx.execute(
            concat!(
                "UPDATE mail_domains SET receiving_at = coalesce(receiving_at, ",
                sql_now!(),
                "), mail_servers_before = coalesce(mail_servers_before, ?2) WHERE name = ?1"
            ),
            (&name, before),
        ),
        None => tx.execute(
            "UPDATE mail_domains SET receiving_at = NULL, mail_servers_before = NULL
                 WHERE name = ?1",
            [&name],
        ),
    })
    .await
    .map_err(Error::from)?;
    Ok(())
}

// Records.

/// Which record it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Purpose {
    Spf,
    Dkim,
    Dmarc,
}

/// What a record needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Needs {
    /// There's no such record yet.
    New,
    /// The one that's there changes.
    Change,
    Nothing,
}

/// A TXT record the domain should have.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Record {
    pub purpose: Purpose,
    pub name: String,
    pub value: String,
    pub needs: Needs,
    /// Whether the domain's name servers give it out now.
    pub seen: bool,
    /// Every TXT record the name should have, with this one.
    #[serde(skip)]
    all: Vec<String>,
}

/// How a domain's records are.
pub(crate) struct Records {
    pub records: Vec<Record>,
    /// Whether Accordion can change them.
    pub managed: bool,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PlanError {
    #[error(
        "{0} has more than one SPF record, and other servers ignore them all. Keep one, then \
         try again."
    )]
    ManySpf(String),
    #[error(
        "Accordion couldn't look up {0}. Check the server's internet connection, then try again."
    )]
    Lookup(String),
    #[error("{0}")]
    Host(String),
}

impl Domain {
    /// What the domain's records are and should be. `sender` is the name
    /// this server sends from, such as `mail.home.example.com`.
    pub(crate) async fn records(
        &self,
        internet: &dyn Internet,
        sender: &str,
    ) -> Result<Records, PlanError> {
        let names = [
            self.name.clone(),
            format!("{}._domainkey.{}", self.key.selector, self.name),
            format!("_dmarc.{}", self.name),
        ];
        let (first, rest) = tokio::join!(internet.records(&names[0]), async {
            tokio::join!(internet.records(&names[1]), internet.records(&names[2]))
        });
        let (managed, kept) = match (first, rest.0, rest.1) {
            (Ok(a), Ok(b), Ok(c)) => (true, Some([a, b, c])),
            (Err(RecordsError::NotManaged), ..)
            | (_, Err(RecordsError::NotManaged), _)
            | (_, _, Err(RecordsError::NotManaged)) => (false, None),
            (Err(RecordsError::Failed(why)), ..)
            | (_, Err(RecordsError::Failed(why)), _)
            | (_, _, Err(RecordsError::Failed(why))) => return Err(PlanError::Host(why)),
        };
        let (a, b, c) = tokio::join!(
            internet.texts(&names[0]),
            internet.texts(&names[1]),
            internet.texts(&names[2]),
        );
        let mut served = Vec::with_capacity(3);
        for (answer, name) in [a, b, c].into_iter().zip(&names) {
            served.push(match answer {
                Ok(texts) => texts,
                Err(LookupError::NoName | LookupError::NoRecord) => Vec::new(),
                Err(LookupError::Failed(why)) => {
                    tracing::debug!(%name, %why, "couldn't look up a domain's records");
                    return Err(PlanError::Lookup(name.clone()));
                }
            });
        }
        // Where Accordion can change them, what the DNS host has counts,
        // since its servers may be minutes behind.
        let [at, key, policy] = match kept {
            Some(kept) => kept,
            None => [served[0].clone(), served[1].clone(), served[2].clone()],
        };
        let [name, key_name, policy_name] = names;
        let mut records = vec![
            spf(name, &at, sender)?,
            dkim(key_name, &key, self.key.record()),
            dmarc(policy_name, &policy),
        ];
        for (record, served) in records.iter_mut().zip(&served) {
            record.seen = match record.purpose {
                // Someone may word it their own way, as long as it names
                // this server.
                Purpose::Spf => served.iter().any(|text| is_spf(text) && lets(text, sender)),
                _ => served.contains(&record.value),
            };
        }
        Ok(Records { records, managed })
    }

    /// Changes the domain's records at the DNS host to what they should be.
    pub(crate) async fn change_records(
        &self,
        db: &Database,
        internet: &dyn Internet,
        sender: &str,
    ) -> Result<(), PlanError> {
        let Records { records, managed } = self.records(internet, sender).await?;
        if !managed {
            return Err(PlanError::Host(RecordsError::NotManaged.to_string()));
        }
        let mut made = self.made;
        for record in records {
            if record.needs == Needs::Nothing {
                continue;
            }
            internet
                .set_records(&record.name, record.all)
                .await
                .map_err(|err| PlanError::Host(err.to_string()))?;
            match record.purpose {
                Purpose::Spf => made.spf |= record.needs == Needs::New,
                Purpose::Dmarc => made.dmarc = true,
                // Its name is only ever this server's.
                Purpose::Dkim => {}
            }
        }
        let (name, made) = (self.name.clone(), serde_json::to_string(&made));
        let kept: rusqlite::Result<_> = db
            .write(move |tx| {
                tx.execute(
                    "UPDATE mail_domains SET made = ?2 WHERE name = ?1",
                    (name, made.unwrap_or_default()),
                )
            })
            .await;
        if let Err(err) = kept {
            // Taking the domain out later leaves a record that does no harm.
            tracing::warn!(%err, "couldn't note which records were made");
        }
        Ok(())
    }

    /// Takes this server out of the domain's records, and leaves the rest.
    pub(crate) async fn clear_records(
        &self,
        internet: &dyn Internet,
        sender: &str,
    ) -> Result<(), RecordsError> {
        if self.receiving_at.is_some() {
            self.send_mail_back(internet, sender).await?;
        }
        let before = internet.records(&self.name).await?;
        let after: Vec<String> = before
            .iter()
            .filter_map(|text| match is_spf(text) {
                true => without(text, sender, self.made.spf),
                false => Some(text.clone()),
            })
            .collect();
        if after != before {
            internet.set_records(&self.name, after).await?;
        }
        let key = format!("{}._domainkey.{}", self.key.selector, self.name);
        if !internet.records(&key).await?.is_empty() {
            internet.set_records(&key, Vec::new()).await?;
        }
        let policy = format!("_dmarc.{}", self.name);
        // Someone may have changed it since.
        if self.made.dmarc && internet.records(&policy).await? == [POLICY] {
            internet.set_records(&policy, Vec::new()).await?;
        }
        Ok(())
    }
}

impl Domain {
    /// Puts back the MX records the domain had before its mail came here,
    /// unless someone has changed them since.
    pub(crate) async fn send_mail_back(
        &self,
        internet: &dyn Internet,
        sender: &str,
    ) -> Result<(), RecordsError> {
        let now = internet.mail_records(&self.name).await?;
        if !now
            .iter()
            .any(|server| server.host.eq_ignore_ascii_case(sender))
        {
            return Ok(());
        }
        let before = self
            .mail_servers_before
            .iter()
            .map(|(preference, host)| MailServer {
                preference: *preference,
                host: host.clone(),
            })
            .collect();
        internet.set_mail_records(&self.name, before).await
    }
}

/// What Accordion's DMARC record says: take the mail either way. It's a
/// start that can't lose mail someone sends through another service.
const POLICY: &str = "v=DMARC1; p=none";

fn is_spf(text: &str) -> bool {
    let first = text.split_whitespace().next().unwrap_or_default();
    first.eq_ignore_ascii_case("v=spf1")
}

/// Whether an SPF record lets `sender` send.
fn lets(spf: &str, sender: &str) -> bool {
    spf.split_whitespace().any(|term| is_term(term, sender))
}

fn is_term(term: &str, sender: &str) -> bool {
    let term = term.strip_prefix('+').unwrap_or(term);
    term.split_once(':').is_some_and(|(kind, host)| {
        kind.eq_ignore_ascii_case("a") && host.eq_ignore_ascii_case(sender)
    })
}

/// The domain's SPF record with this server in it. It goes first, so it
/// counts however the rest ends.
fn spf(name: String, records: &[String], sender: &str) -> Result<Record, PlanError> {
    let mut found = records.iter().enumerate().filter(|(_, text)| is_spf(text));
    let first = found.next();
    if found.next().is_some() {
        return Err(PlanError::ManySpf(name));
    }
    let mut all = records.to_vec();
    let (value, needs) = match first {
        None => {
            let value = format!("v=spf1 a:{sender} ~all");
            all.push(value.clone());
            (value, Needs::New)
        }
        Some((_, text)) if lets(text, sender) => (text.clone(), Needs::Nothing),
        Some((at, text)) => {
            let rest = text
                .split_whitespace()
                .skip(1)
                .collect::<Vec<_>>()
                .join(" ");
            let value = format!("v=spf1 a:{sender} {rest}").trim_end().to_owned();
            all[at].clone_from(&value);
            (value, Needs::Change)
        }
    };
    Ok(Record {
        purpose: Purpose::Spf,
        name,
        value,
        needs,
        seen: false,
        all,
    })
}

/// An SPF record without this server, or `None` when that was all it was
/// for.
fn without(spf: &str, sender: &str, made: bool) -> Option<String> {
    let rest: Vec<&str> = spf
        .split_whitespace()
        .filter(|term| !is_term(term, sender))
        .collect();
    let empty = matches!(rest[..], [_] | [_, "~all"]);
    (!(made && empty)).then(|| rest.join(" "))
}

fn dkim(name: String, records: &[String], value: String) -> Record {
    let needs = match records {
        [only] if *only == value => Needs::Nothing,
        [] => Needs::New,
        _ => Needs::Change,
    };
    Record {
        purpose: Purpose::Dkim,
        name,
        all: vec![value.clone()],
        value,
        needs,
        seen: false,
    }
}

fn dmarc(name: String, records: &[String]) -> Record {
    let is_policy = |text: &&String| {
        text.trim_start()
            .to_ascii_lowercase()
            .starts_with("v=dmarc1")
    };
    let (value, needs) = match records.iter().find(is_policy) {
        Some(text) => (text.clone(), Needs::Nothing),
        None => (POLICY.to_owned(), Needs::New),
    };
    let mut all = records.to_vec();
    if needs == Needs::New {
        all.push(value.clone());
    }
    Record {
        purpose: Purpose::Dmarc,
        name,
        value,
        needs,
        seen: false,
        all,
    }
}

/// Who looks after mail at a server, when the name says so, for telling
/// people where a domain's mail goes now.
pub(crate) fn service(host: &str) -> Option<&'static str> {
    const SERVICES: [(&str, &str); 14] = [
        ("google.com", "Google"),
        ("googlemail.com", "Google"),
        ("outlook.com", "Microsoft"),
        ("hotmail.com", "Microsoft"),
        ("mx.microsoft", "Microsoft"),
        ("protonmail.ch", "Proton"),
        ("messagingengine.com", "Fastmail"),
        ("yahoodns.net", "Yahoo"),
        ("icloud.com", "iCloud"),
        ("zoho.com", "Zoho"),
        ("zoho.eu", "Zoho"),
        ("mx.cloudflare.net", "Cloudflare"),
        ("mailgun.org", "Mailgun"),
        ("tutanota.de", "Tuta"),
    ];
    SERVICES.iter().find_map(|(domain, name)| {
        host.strip_suffix(domain)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            .then_some(*name)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: &str = "mail.home.example.com";

    fn plan(records: &[&str]) -> (String, Needs, Vec<String>) {
        let records: Vec<String> = records.iter().map(|&text| text.to_owned()).collect();
        let record = spf("example.com".into(), &records, SENDER).unwrap();
        (record.value, record.needs, record.all)
    }

    #[test]
    fn joins_the_spf_record_thats_there() {
        assert_eq!(
            plan(&["check=1"]),
            (
                "v=spf1 a:mail.home.example.com ~all".into(),
                Needs::New,
                vec![
                    "check=1".into(),
                    "v=spf1 a:mail.home.example.com ~all".into()
                ]
            )
        );
        let joined = "v=spf1 a:mail.home.example.com include:_spf.google.com ~all";
        assert_eq!(
            plan(&["V=SPF1  include:_spf.google.com ~all", "check=1"]),
            (
                joined.into(),
                Needs::Change,
                vec![joined.into(), "check=1".into()]
            )
        );
        for there in [joined, "v=spf1 mx +A:Mail.Home.Example.com -all"] {
            assert_eq!(plan(&[there]).1, Needs::Nothing);
            assert_eq!(plan(&[there]).0, there);
        }
        assert_eq!(
            plan(&["v=spf1 redirect=_spf.example.net"]).0,
            "v=spf1 a:mail.home.example.com redirect=_spf.example.net"
        );
        // Not SPF, though it looks like it.
        assert_eq!(plan(&["v=spf10 ~all"]).1, Needs::New);
        let two = ["v=spf1 ~all".to_owned(), "v=spf1 -all".to_owned()];
        assert!(matches!(
            spf("example.com".into(), &two, SENDER),
            Err(PlanError::ManySpf(_))
        ));
    }

    #[test]
    fn leaves_the_spf_record_again() {
        let ours = "v=spf1 a:mail.home.example.com ~all";
        assert_eq!(without(ours, SENDER, true), None);
        // It was there before, so it stays, even if it says little.
        assert_eq!(without(ours, SENDER, false).unwrap(), "v=spf1 ~all");
        let more = "v=spf1 a:mail.home.example.com include:a.example ~all";
        assert_eq!(
            without(more, SENDER, true).unwrap(),
            "v=spf1 include:a.example ~all"
        );
    }

    #[test]
    fn keeps_a_dmarc_record_thats_there() {
        let strict = ["v=DMARC1; p=reject".to_owned()];
        let record = dmarc("_dmarc.example.com".into(), &strict);
        assert_eq!(
            (record.value, record.needs),
            (strict[0].clone(), Needs::Nothing)
        );
        let record = dmarc("_dmarc.example.com".into(), &["other".to_owned()]);
        assert_eq!(record.needs, Needs::New);
        assert_eq!(record.all, ["other", POLICY]);
    }

    #[test]
    fn knows_domains() {
        for (typed, domain) in [
            ("Example.com", Some("example.com")),
            (" example.com. ", Some("example.com")),
            ("bücher.example", Some("xn--bcher-kva.example")),
            ("example", None),
            ("192.168.1.1", None),
            ("sam@example.com", None),
            ("https://example.com", None),
            ("my_domain.example", None),
            ("-a.example", None),
            ("", None),
        ] {
            assert_eq!(plain_domain(typed).as_deref(), domain, "{typed}");
        }
    }

    #[test]
    fn names_services() {
        assert_eq!(service("aspmx.l.google.com"), Some("Google"));
        assert_eq!(service("smtp.google.com"), Some("Google"));
        assert_eq!(
            service("example-com.mail.protection.outlook.com"),
            Some("Microsoft")
        );
        assert_eq!(service("mail.notgoogle.com"), None);
    }
}
