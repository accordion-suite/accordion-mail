//! Sending through a relay: a mail company that passes a domain's mail on,
//! for servers that won't take it from a home (decision 44).
//!
//! Mail goes out directly. A domain can have a relay to fall back on, for
//! servers that turn this one away, or for everything. When a server turns
//! this one away, the message goes through the relay at once, and so does
//! the domain's mail to that server's domain for [`REMEMBERED_FOR`]. The
//! relay can read what goes through it, so it gets only what it has to.

use accordion_core::db::rusqlite::{self, OptionalExtension, Row};
use accordion_core::db::{Database, Migration};
use accordion_core::sql_now;
use accordion_module::Internet;
use serde::Serialize;

use crate::smtp::{self, Outcome, Parcel, Reason, Report, Way};
use crate::store::Error;
use crate::sts;

pub(crate) const MIGRATION: Migration = Migration {
    version: 13,
    name: "Send through a relay",
    sql: "
        -- The relay each domain falls back on, if it has one.
        CREATE TABLE mail_relays (
            domain TEXT PRIMARY KEY REFERENCES mail_domains (name) ON DELETE CASCADE,
            -- One of the services Accordion knows, or NULL for another.
            service TEXT,
            host TEXT NOT NULL,
            port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            -- Whether all mail outside goes through it, rather than mail to
            -- servers that turn this one away.
            everything INTEGER NOT NULL CHECK (everything IN (0, 1)),
            -- What the domain's SPF record needs, such as
            -- include:spf.smtp2go.com, if anything.
            spf TEXT,
            added_at TEXT NOT NULL,
            -- Why the last try failed, until one works.
            problem TEXT,
            problem_at TEXT
        ) STRICT, WITHOUT ROWID;

        -- Domains whose servers turned this one away, which a domain's mail
        -- goes to through its relay for a while.
        CREATE TABLE mail_relay_routes (
            domain TEXT NOT NULL REFERENCES mail_relays (domain) ON DELETE CASCADE,
            -- Where the mail went, as DNS has it.
            destination TEXT NOT NULL,
            -- What its server said.
            said TEXT NOT NULL,
            since TEXT NOT NULL,
            until TEXT NOT NULL,
            PRIMARY KEY (domain, destination)
        ) STRICT, WITHOUT ROWID;
    ",
};

/// How long a domain's mail goes through the relay after its server turned
/// this one away, before trying directly again. Lists of home addresses
/// change, and so does a server's name for itself.
pub(crate) const REMEMBERED_FOR: &str = "+30 days";

/// A relay service whose settings Accordion fills in.
#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct Service {
    pub id: &'static str,
    pub name: &'static str,
    /// Amazon's depends on the region, so this is one to change.
    pub host: &'static str,
    pub port: u16,
    /// What the domain's SPF record needs, if anything. Amazon's sends
    /// from addresses of its own, so its doesn't.
    pub spf: Option<&'static str>,
}

pub(crate) const SERVICES: [Service; 2] = [
    Service {
        id: "smtp2go",
        name: "SMTP2GO",
        host: "mail.smtp2go.com",
        port: 587,
        spf: Some("include:spf.smtp2go.com"),
    },
    Service {
        id: "ses",
        name: "Amazon SES",
        host: "email-smtp.us-east-1.amazonaws.com",
        port: 587,
        spf: None,
    },
];

/// A domain's relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Relay {
    pub domain: String,
    pub service: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub everything: bool,
    pub spf: Option<String>,
    pub problem: Option<String>,
    pub problem_at: Option<String>,
}

impl Relay {
    /// What to call it: the service's name, or its server's.
    pub(crate) fn name(&self) -> String {
        self.service
            .as_deref()
            .and_then(|id| SERVICES.iter().find(|service| service.id == id))
            .map_or_else(|| self.host.clone(), |service| service.name.to_owned())
    }

    /// Whether the port starts encrypted (SMTPS), rather than asking for it
    /// with STARTTLS.
    pub(crate) fn starts_encrypted(&self) -> bool {
        self.port == 465
    }
}

fn relay_from(row: &Row<'_>) -> rusqlite::Result<Relay> {
    Ok(Relay {
        domain: row.get(0)?,
        service: row.get(1)?,
        host: row.get(2)?,
        port: row.get(3)?,
        username: row.get(4)?,
        password: row.get(5)?,
        everything: row.get(6)?,
        spf: row.get(7)?,
        problem: row.get(8)?,
        problem_at: row.get(9)?,
    })
}

/// A domain's relay, if it has one.
pub(crate) async fn find(db: &Database, domain: &str) -> Result<Option<Relay>, Error> {
    let domain = domain.to_owned();
    db.read(move |conn| {
        conn.prepare_cached(
            "SELECT domain, service, host, port, username, password, everything, spf, problem,
                    problem_at
             FROM mail_relays WHERE domain = ?1",
        )?
        .query_row([domain], relay_from)
        .optional()
        .map_err(Error::from)
    })
    .await
}

/// Gives a domain this relay, in place of any it had. The domains it went
/// through the old one for go through the new one.
pub(crate) async fn set(db: &Database, relay: Relay) -> Result<(), Error> {
    db.write(move |tx| {
        tx.execute(
            concat!(
                "INSERT INTO mail_relays (domain, service, host, port, username, password,
                     everything, spf, added_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ",
                sql_now!(),
                ") ON CONFLICT (domain) DO UPDATE SET service = ?2, host = ?3, port = ?4,
                     username = ?5, password = ?6, everything = ?7, spf = ?8, problem = NULL,
                     problem_at = NULL"
            ),
            (
                &relay.domain,
                &relay.service,
                &relay.host,
                relay.port,
                &relay.username,
                &relay.password,
                relay.everything,
                &relay.spf,
            ),
        )
    })
    .await
    .map_err(Error::from)?;
    Ok(())
}

/// Takes a domain's relay away, so all its mail goes directly.
pub(crate) async fn remove(db: &Database, domain: &str) -> Result<(), Error> {
    let domain = domain.to_owned();
    db.write(move |tx| tx.execute("DELETE FROM mail_relays WHERE domain = ?1", [domain]))
        .await
        .map_err(Error::from)?;
    Ok(())
}

/// Notes how the last try through a relay went.
pub(crate) async fn note(
    db: &Database,
    domain: &str,
    problem: Option<String>,
) -> Result<(), Error> {
    let domain = domain.to_owned();
    db.write(move |tx| {
        tx.execute(
            concat!(
                "UPDATE mail_relays SET problem = ?2,
                     problem_at = CASE WHEN ?2 IS NULL THEN NULL ELSE ",
                sql_now!(),
                " END
                 WHERE domain = ?1 AND problem IS NOT ?2"
            ),
            (domain, problem),
        )
    })
    .await
    .map_err(Error::from)?;
    Ok(())
}

/// A domain that mail goes to through the relay, for now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Route {
    pub destination: String,
    pub said: String,
    pub since: String,
}

/// Whether a domain's mail to `destination` goes through its relay for
/// now.
pub(crate) async fn routed(db: &Database, domain: &str, destination: &str) -> Result<bool, Error> {
    let (domain, destination) = (domain.to_owned(), destination.to_owned());
    db.read(move |conn| {
        conn.prepare_cached(concat!(
            "SELECT EXISTS (SELECT 1 FROM mail_relay_routes
                 WHERE domain = ?1 AND destination = ?2 AND until > ",
            sql_now!(),
            ")"
        ))?
        .query_row((domain, destination), |row| row.get(0))
        .map_err(Error::from)
    })
    .await
}

/// Has a domain's mail to `destination` go through its relay for a while.
pub(crate) async fn route(
    db: &Database,
    domain: &str,
    destination: &str,
    said: &str,
) -> Result<(), Error> {
    let (domain, destination, said) = (domain.to_owned(), destination.to_owned(), said.to_owned());
    db.write(move |tx| {
        tx.execute(
            concat!(
                "INSERT INTO mail_relay_routes (domain, destination, said, since, until)
                 VALUES (?1, ?2, ?3, ",
                sql_now!(),
                ", strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?4))
                 ON CONFLICT (domain, destination) DO UPDATE SET said = ?3, until = excluded.until"
            ),
            (domain, destination, said, REMEMBERED_FOR),
        )
    })
    .await
    .map_err(Error::from)?;
    Ok(())
}

/// The domains a domain's mail goes to through its relay for now.
pub(crate) async fn routes(db: &Database, domain: &str) -> Result<Vec<Route>, Error> {
    let domain = domain.to_owned();
    db.read(move |conn| {
        conn.prepare_cached(concat!(
            "SELECT destination, said, since FROM mail_relay_routes
             WHERE domain = ?1 AND until > ",
            sql_now!(),
            " ORDER BY destination"
        ))?
        .query_map([domain], |row| {
            Ok(Route {
                destination: row.get(0)?,
                said: row.get(1)?,
                since: row.get(2)?,
            })
        })?
        .collect::<Result<_, _>>()
        .map_err(Error::from)
    })
    .await
}

/// Has a domain's mail to `destination` go directly again.
pub(crate) async fn unroute(db: &Database, domain: &str, destination: &str) -> Result<bool, Error> {
    let (domain, destination) = (domain.to_owned(), destination.to_owned());
    db.write(move |tx| {
        tx.execute(
            "DELETE FROM mail_relay_routes WHERE domain = ?1 AND destination = ?2",
            (domain, destination),
        )
    })
    .await
    .map(|deleted| deleted > 0)
    .map_err(Error::from)
}

/// How a message went to one domain.
pub(crate) struct Sent {
    pub report: Report,
    /// Whether any of it went through the relay.
    pub relayed: bool,
}

/// Sends a message from `domain` to the people in `parcel`, the way the
/// domain's settings say: through its relay when it's for everything, or
/// when the other domain turned this server away lately, and otherwise
/// directly, keeping to the other domain's MTA-STS policy. Addresses whose
/// server turns this one away go through the relay at once, if there is
/// one.
pub(crate) async fn send(
    db: &Database,
    internet: &dyn Internet,
    domain: &str,
    parcel: &Parcel<'_>,
) -> Result<Sent, Error> {
    let relay = find(db, domain).await?;
    if let Some(relay) = &relay
        && (relay.everything || routed(db, domain, parcel.domain).await?)
    {
        let report = smtp::deliver(internet, parcel, Way::Relay(relay)).await;
        note_how_it_went(db, domain, &report).await?;
        return Ok(Sent {
            report,
            relayed: true,
        });
    }
    let policy = sts::enforced(db, internet, parcel.domain).await;
    let mut report = smtp::deliver(internet, parcel, Way::Direct(policy.as_ref())).await;
    let Some(relay) = relay else {
        return Ok(Sent {
            report,
            relayed: false,
        });
    };
    let turned: Vec<(usize, String)> = report
        .outcomes
        .iter()
        .enumerate()
        .filter_map(|(at, outcome)| match outcome {
            Outcome::Refused(Reason::Said(said)) | Outcome::Later(Reason::Said(said))
                if turns_away(said) =>
            {
                Some((at, said.clone()))
            }
            _ => None,
        })
        .collect();
    let Some((_, said)) = turned.first() else {
        return Ok(Sent {
            report,
            relayed: false,
        });
    };
    route(db, domain, parcel.domain, said).await?;
    let to: Vec<String> = turned
        .iter()
        .map(|(at, _)| parcel.to[*at].clone())
        .collect();
    let again = Parcel { to: &to, ..*parcel };
    let relayed = smtp::deliver(internet, &again, Way::Relay(&relay)).await;
    note_how_it_went(db, domain, &relayed).await?;
    for ((at, _), outcome) in turned.iter().zip(relayed.outcomes) {
        report.outcomes[*at] = outcome;
    }
    Ok(Sent {
        report,
        relayed: true,
    })
}

/// Notes why the relay didn't work, or that it did.
async fn note_how_it_went(db: &Database, domain: &str, report: &Report) -> Result<(), Error> {
    let mut problem = None;
    for outcome in &report.outcomes {
        match outcome {
            Outcome::Later(Reason::Relay(why)) => problem = Some(why.clone()),
            // The relay answered for this one.
            _ => return note(db, domain, None).await,
        }
    }
    note(db, domain, problem).await
}

/// Whether a server's answer turns this server away, rather than the
/// message or an address: a refusal about policy or where mail comes from
/// (status 5.7.x or 4.7.x), or one that names a blocklist. Those are what
/// a relay gets past. One about the address, such as 5.1.1, isn't.
pub(crate) fn turns_away(said: &str) -> bool {
    let mut words = said.split_whitespace();
    let code = words.next().unwrap_or_default();
    if !(code.starts_with('4') || code.starts_with('5')) {
        return false;
    }
    let status = words.next().unwrap_or_default();
    let mut parts = status.split('.');
    let enhanced = (parts.next(), parts.next(), parts.next());
    if let (Some("4" | "5"), Some(subject), Some(detail)) = enhanced
        && detail.bytes().all(|byte| byte.is_ascii_digit())
    {
        // An address that doesn't exist is still that, through a relay.
        return subject == "7";
    }
    let said = said.to_ascii_lowercase();
    [
        "blocked",
        "blocklist",
        "blacklist",
        "block list",
        "spamhaus",
        "reputation",
        "residential",
        "dynamic ip",
    ]
    .iter()
    .any(|word| said.contains(word))
}

/// What an SPF term for a relay has to look like.
pub(crate) fn spf_term(text: &str) -> Option<String> {
    let text = text.trim().to_ascii_lowercase();
    let (kind, value) = text.split_once(':')?;
    let fits = matches!(kind, "include" | "a" | "mx" | "ip4" | "ip6")
        && !value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_:/".contains(&byte));
    fits.then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_when_this_server_is_turned_away() {
        for said in [
            "550 5.7.1 Service unavailable, Client host [203.0.113.7] blocked using Spamhaus",
            "550 5.7.1 [203.0.113.7] Messages from this address weren't sent: on our block list",
            "421 4.7.28 Our system has detected an unusual rate of unsolicited mail",
            "550 5.7.25 The IP address sending this message does not have a PTR record setup",
            "554 Your address is listed on a blocklist",
            "550 rejected: dynamic IP address range",
        ] {
            assert!(turns_away(said), "{said}");
        }
        for said in [
            "550 5.1.1 The email account that you tried to reach does not exist",
            "552 5.2.2 The recipient's inbox is out of storage space",
            "452 4.2.2 Mailbox full",
            "550 No such user here",
            "250 2.0.0 OK",
            "",
        ] {
            assert!(!turns_away(said), "{said}");
        }
    }

    #[test]
    fn takes_spf_terms() {
        assert_eq!(
            spf_term(" Include:spf.example.net ").as_deref(),
            Some("include:spf.example.net")
        );
        assert_eq!(
            spf_term("ip4:192.0.2.0/24").as_deref(),
            Some("ip4:192.0.2.0/24")
        );
        for broken in [
            "spf.example.net",
            "include:",
            "redirect:x.example",
            "include:a b",
            "all",
        ] {
            assert_eq!(spf_term(broken), None, "{broken}");
        }
    }
}
