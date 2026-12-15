//! Domains that ask for their mail to come only over checked encryption
//! (MTA-STS, RFC 8461).
//!
//! A domain says it has a policy with a TXT record at `_mta-sts.{domain}`,
//! and keeps the policy itself at
//! `https://mta-sts.{domain}/.well-known/mta-sts.txt`. A policy of
//! `enforce` names the servers that take its mail. Mail goes only to those,
//! over encryption whose certificate an authority vouches for, or waits.
//!
//! Accordion keeps each policy for as long as it says, and fetches it again
//! when the TXT record's ID changes. Someone in between can hide the TXT
//! record, so a policy that's kept goes on counting until it runs out.

use accordion_core::db::rusqlite::OptionalExtension;
use accordion_core::db::{Database, Migration};
use accordion_core::sql_now;
use accordion_module::Internet;
use accordion_module::internet::LookupError;

use crate::store::Error;

pub(crate) const MIGRATION: Migration = Migration {
    version: 12,
    name: "Follow the encryption policies of domains mail goes to",
    sql: "
        -- The MTA-STS policies of domains mail went to.
        CREATE TABLE mail_policies (
            domain TEXT PRIMARY KEY,
            -- The ID in the domain's TXT record when it was fetched.
            id TEXT NOT NULL,
            mode TEXT NOT NULL CHECK (mode IN ('enforce', 'testing', 'none')),
            -- The servers it names, one to a line, such as *.example.net.
            mx TEXT NOT NULL,
            fetched_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        ) STRICT, WITHOUT ROWID;
    ",
};

/// The largest policy taken. RFC 8461 suggests 64 KB.
const MAX_POLICY: usize = 64 * 1024;

/// The longest a policy is kept: RFC 8461's most, a year.
const MAX_AGE: u64 = 31_557_600;

/// What a domain asks of the servers that take its mail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Policy {
    pub mode: Mode,
    /// Names, or `*.` and a name for any one name under it.
    pub mx: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Mail goes only to the servers it names, with checked encryption.
    Enforce,
    /// The domain wants to hear what would fail, and mail goes as usual.
    Testing,
    /// The domain has stopped asking.
    None,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Testing => "testing",
            Self::None => "none",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "enforce" => Some(Self::Enforce),
            "testing" => Some(Self::Testing),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

impl Policy {
    /// Whether mail may go to `host` under the policy.
    pub(crate) fn allows(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.mx.iter().any(|pattern| {
            let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
            match pattern.strip_prefix("*.") {
                // A wildcard stands for one name, as in certificates.
                Some(parent) => host
                    .split_once('.')
                    .is_some_and(|(first, rest)| !first.is_empty() && rest == parent),
                None => host == pattern,
            }
        })
    }
}

/// The policy that `domain`'s mail has to follow now, if it has one that
/// asks for anything.
pub(crate) async fn enforced(
    db: &Database,
    internet: &dyn Internet,
    domain: &str,
) -> Option<Policy> {
    match policy(db, internet, domain).await {
        Ok(Some(policy)) if policy.mode == Mode::Enforce => Some(policy),
        Ok(_) => None,
        Err(err) => {
            tracing::warn!(%err, %domain, "couldn't look at a domain's encryption policy");
            None
        }
    }
}

/// A domain's policy, fetched again when its TXT record says it changed.
async fn policy(
    db: &Database,
    internet: &dyn Internet,
    domain: &str,
) -> Result<Option<Policy>, Error> {
    let kept = kept(db, domain).await?;
    let id = match internet.lookup_texts(&format!("_mta-sts.{domain}")).await {
        Ok(texts) => record_id(&texts),
        // A domain that never had a policy, or a lookup that failed: either
        // way, what's kept stands until it runs out.
        Err(LookupError::NoName | LookupError::NoRecord | LookupError::Failed(_)) => None,
    };
    let Some(id) = id else {
        return Ok(kept.map(|(_, policy)| policy));
    };
    if let Some((kept_id, policy)) = &kept
        && *kept_id == id
    {
        return Ok(Some(policy.clone()));
    }
    let address = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt");
    let fetched = match internet.fetch_exactly(&address, MAX_POLICY).await {
        Ok(fetched) => fetched,
        Err(err) => {
            tracing::debug!(%err, %domain, "couldn't fetch a domain's MTA-STS policy");
            return Ok(kept.map(|(_, policy)| policy));
        }
    };
    let plain = fetched.kind.as_deref().is_none_or(|kind| {
        kind.split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/plain"))
    });
    let Some((policy, max_age)) = plain
        .then(|| parse(&String::from_utf8_lossy(&fetched.body)))
        .flatten()
    else {
        tracing::debug!(%domain, "a domain's MTA-STS policy can't be read");
        return Ok(kept.map(|(_, policy)| policy));
    };
    keep(db, domain, &id, &policy, max_age).await?;
    Ok(Some(policy))
}

/// The ID in a domain's `_mta-sts` TXT records, if exactly one says it has
/// a policy.
fn record_id(texts: &[String]) -> Option<String> {
    let mut found = texts
        .iter()
        .filter(|text| text.trim_start().starts_with("v=STSv1"));
    let text = found.next()?;
    if found.next().is_some() {
        return None;
    }
    text.split(';').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        let value = value.trim();
        let fits = !value.is_empty()
            && value.len() <= 32
            && value.bytes().all(|byte| byte.is_ascii_alphanumeric());
        (key.trim() == "id" && fits).then(|| value.to_owned())
    })
}

/// A policy, with how many seconds to keep it.
fn parse(text: &str) -> Option<(Policy, u64)> {
    let mut version = None;
    let mut mode = None;
    let mut max_age = None;
    let mut mx = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "version" => version = Some(value),
            "mode" => mode = Mode::parse(value),
            "max_age" => max_age = value.parse::<u64>().ok(),
            "mx" if !value.is_empty() => mx.push(value.to_owned()),
            _ => {}
        }
    }
    let mode = mode?;
    if version != Some("STSv1") || (mode != Mode::None && mx.is_empty()) {
        return None;
    }
    Some((Policy { mode, mx }, max_age?.min(MAX_AGE)))
}

/// The policy kept for a domain, with its ID, while it lasts.
async fn kept(db: &Database, domain: &str) -> Result<Option<(String, Policy)>, Error> {
    let domain = domain.to_owned();
    db.read(move |conn| {
        conn.prepare_cached(concat!(
            "SELECT id, mode, mx FROM mail_policies WHERE domain = ?1 AND expires_at > ",
            sql_now!()
        ))?
        .query_row([domain], |row| {
            let mode: String = row.get(1)?;
            let mx: String = row.get(2)?;
            Ok((
                row.get(0)?,
                Policy {
                    mode: Mode::parse(&mode).unwrap_or(Mode::None),
                    mx: mx.lines().map(str::to_owned).collect(),
                },
            ))
        })
        .optional()
        .map_err(Error::from)
    })
    .await
}

async fn keep(
    db: &Database,
    domain: &str,
    id: &str,
    policy: &Policy,
    max_age: u64,
) -> Result<(), Error> {
    let (domain, id) = (domain.to_owned(), id.to_owned());
    let (mode, mx) = (policy.mode.as_str(), policy.mx.join("\n"));
    db.write(move |tx| {
        tx.execute(
            concat!(
                "INSERT INTO mail_policies (domain, id, mode, mx, fetched_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ",
                sql_now!(),
                ", strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?5))
                 ON CONFLICT (domain) DO UPDATE SET id = ?2, mode = ?3, mx = ?4,
                     fetched_at = excluded.fetched_at, expires_at = excluded.expires_at"
            ),
            (domain, id, mode, mx, format!("+{max_age} seconds")),
        )
    })
    .await
    .map_err(Error::from)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_policies() {
        let text = "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmax_age: 604800\r\n";
        let (policy, age) = parse(text).unwrap();
        assert_eq!(policy.mode, Mode::Enforce);
        assert_eq!(policy.mx, ["mail.example.com", "*.example.net"]);
        assert_eq!(age, 604_800);
        // Plain line feeds, a year and more, and a policy that asks nothing.
        let (_, age) = parse("version: STSv1\nmode: none\nmax_age: 99999999999\n").unwrap();
        assert_eq!(age, MAX_AGE);
        for broken in [
            "mode: enforce\nmx: a.example\nmax_age: 1",
            "version: STSv2\nmode: enforce\nmx: a.example\nmax_age: 1",
            "version: STSv1\nmode: always\nmx: a.example\nmax_age: 1",
            "version: STSv1\nmode: enforce\nmax_age: 1",
            "version: STSv1\nmode: enforce\nmx: a.example",
            "<html>Not found</html>",
        ] {
            assert_eq!(parse(broken), None, "{broken}");
        }
    }

    #[test]
    fn matches_servers_as_certificates_do() {
        let policy = Policy {
            mode: Mode::Enforce,
            mx: vec!["mail.example.com".into(), "*.example.net".into()],
        };
        for (host, allowed) in [
            ("mail.example.com", true),
            ("MAIL.example.com.", true),
            ("mx1.example.net", true),
            ("example.net", false),
            ("a.b.example.net", false),
            ("other.example.com", false),
            ("mail.example.com.evil.example", false),
        ] {
            assert_eq!(policy.allows(host), allowed, "{host}");
        }
    }

    #[test]
    fn reads_the_id_of_one_record() {
        let id =
            |texts: &[&str]| record_id(&texts.iter().map(|&t| t.to_owned()).collect::<Vec<_>>());
        assert_eq!(
            id(&["v=STSv1; id=20261215T1200;"]).as_deref(),
            Some("20261215T1200")
        );
        assert_eq!(id(&["v=STSv1;id=abc", "other"]).as_deref(), Some("abc"));
        assert_eq!(id(&["v=STSv1; id=a", "v=STSv1; id=b"]), None);
        assert_eq!(id(&["v=STSv1; id=not-allowed"]), None);
        assert_eq!(id(&["v=spf1 -all"]), None);
    }
}
