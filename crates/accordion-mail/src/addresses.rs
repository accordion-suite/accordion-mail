//! Everyone's email address: their username at the server's own name, such
//! as `sam@home.example.com` (decision 44).
//!
//! The server's name can change, and addresses are written into messages
//! for good, so Mail remembers every name the server has had. Mail to
//! someone at any of them still reaches them.

use std::collections::{BTreeSet, HashMap};

use accordion_core::db::Database;
use accordion_core::identity::{self, Identity, User};
use accordion_core::sql_now;
use accordion_module::{ApiError, Services};
use accordion_types::UserId;
use tokio::sync::watch;

use crate::message::Person;
use crate::store::Error;

/// What comes after the @ on a server that has no name in DNS yet. It's
/// what the setup wizard answers to on the home network.
const UNNAMED: &str = "accordion.local";

/// Someone who has an address on this server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Local {
    pub id: UserId,
    pub name: String,
    pub address: String,
}

impl Local {
    pub(crate) fn person(&self) -> Person {
        Person {
            name: Some(self.name.clone()),
            address: self.address.clone(),
        }
    }
}

/// Where mail to an address goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Destination {
    Local(Local),
    /// The address is this server's, but nobody has it.
    Nobody,
    /// It's on another server.
    Elsewhere,
    /// It isn't an address.
    Invalid,
}

#[derive(Clone)]
pub(crate) struct Addresses {
    db: Database,
    identity: Identity,
    server: watch::Receiver<Option<String>>,
}

impl Addresses {
    pub(crate) fn new(services: &Services) -> Self {
        Self {
            db: services.db.clone(),
            identity: services.identity.clone(),
            server: services.server_address.clone(),
        }
    }

    /// What comes after the @ in new messages.
    pub(crate) fn host(&self) -> String {
        self.server
            .borrow()
            .as_deref()
            .unwrap_or(UNNAMED)
            .to_ascii_lowercase()
    }

    /// Remembers the server's name, now that messages are about to carry
    /// it. Returns it.
    pub(crate) async fn remember(&self) -> Result<String, Error> {
        let host = self.host();
        let name = host.clone();
        self.db
            .write(move |tx| {
                tx.prepare_cached(concat!(
                    "INSERT INTO mail_hosts (name, since) VALUES (?1, ",
                    sql_now!(),
                    ") ON CONFLICT DO NOTHING"
                ))?
                .execute([name])
            })
            .await
            .map_err(Error::from)?;
        Ok(host)
    }

    /// Every name after the @ that's this server's: the one it has, and
    /// the ones it had.
    pub(crate) async fn hosts(&self) -> Result<BTreeSet<String>, Error> {
        let mut hosts: BTreeSet<String> = self
            .db
            .read(|conn| {
                conn.prepare("SELECT name FROM mail_hosts")?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()
                    .map_err(Error::from)
            })
            .await?;
        hosts.insert(self.host());
        Ok(hosts)
    }

    pub(crate) fn of(&self, user: &User) -> Local {
        Local {
            id: user.id,
            name: user.display_name.clone(),
            address: format!("{}@{}", user.username, self.host()),
        }
    }

    /// Everyone who can sign in, by name.
    pub(crate) async fn people(&self) -> Result<Vec<Local>, identity::Error> {
        let mut people: Vec<Local> = self
            .identity
            .members()
            .await?
            .iter()
            .filter(|member| member.has_password && !member.turned_off)
            .map(|member| self.of(&member.user))
            .collect();
        people.sort_by_cached_key(|one| (one.name.to_lowercase(), one.address.clone()));
        Ok(people)
    }

    /// Where mail to each of `addresses` goes, in the same order.
    pub(crate) async fn find(&self, addresses: &[&str]) -> Result<Vec<Destination>, ApiError> {
        let hosts = self.hosts().await?;
        // Someone who hasn't set a password yet finds it when they do. An
        // account that's turned off takes no mail.
        let people: HashMap<String, Local> = self
            .identity
            .members()
            .await?
            .iter()
            .filter(|member| !member.turned_off)
            .map(|member| (member.user.username.clone(), self.of(&member.user)))
            .collect();
        Ok(addresses
            .iter()
            .map(|address| {
                let address = address.trim().to_ascii_lowercase();
                match address.rsplit_once('@') {
                    Some((name, host)) if is_address(name, host) => {
                        if !hosts.contains(host) {
                            return Destination::Elsewhere;
                        }
                        match people.get(name) {
                            Some(person) => Destination::Local(person.clone()),
                            None => Destination::Nobody,
                        }
                    }
                    _ => Destination::Invalid,
                }
            })
            .collect())
    }
}

fn is_address(name: &str, host: &str) -> bool {
    let odd = |c: char| c.is_whitespace() || c.is_control() || "<>(),;:\"[]".contains(c);
    !name.is_empty()
        && !name.contains(['@', ' '])
        && !name.contains(odd)
        && !host.contains(odd)
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host.contains('.')
}

#[cfg(test)]
mod tests {
    use super::is_address;

    #[test]
    fn tells_addresses_from_other_words() {
        for (name, host, is) in [
            ("sam", "home.example.com", true),
            ("sam.lee+news", "example.com", true),
            ("", "example.com", false),
            ("sam", "example", false),
            ("sam lee", "example.com", false),
            ("sam", ".example.com", false),
            ("sam", "example.com>", false),
        ] {
            assert_eq!(is_address(name, host), is, "{name}@{host}");
        }
    }
}
