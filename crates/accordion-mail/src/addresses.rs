//! Everyone's email addresses (decision 44).
//!
//! Everyone has one from the start: their username at the server's own
//! name, such as `sam@home.example.com`. With a domain of its own
//! ([`crate::domains`]), everyone has an address there too, and new
//! messages come from that.
//!
//! Names change, and addresses are written into messages for good. So Mail
//! remembers every name the server has had, and every address someone has
//! had at a domain. Mail to any of them still reaches them.
//!
//! People can also have aliases at a domain, groups can have addresses
//! that reach every member, and a domain can have a catch-all
//! ([`crate::aliases`]). Anything after a + reaches whoever has what's
//! before it, so `sam+shop@` is Sam's.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use accordion_core::db::Database;
use accordion_core::db::rusqlite::{self, Transaction};
use accordion_core::identity::{Identity, User};
use accordion_core::sql_now;
use accordion_module::{ApiError, Services};
use accordion_types::{GroupId, UserId};
use tokio::sync::watch;

use crate::domains::{self, plain_domain};
use crate::message::Person;
use crate::store::Error;

/// What comes after the @ on a server that has no name in DNS yet. It's
/// what the setup wizard answers to on the home network.
const UNNAMED: &str = "accordion.local";

/// Names other servers expect to reach whoever runs the mail at, or that
/// messages from Accordion itself have, so nobody gets them.
const RESERVED: [&str; 5] = [
    "abuse",
    "dmarc-reports",
    "mailer-daemon",
    "postmaster",
    "security",
];

/// The longest name before the @, as SMTP has it.
const MAX_NAME: usize = 64;

/// Someone who has an address on this server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Local {
    pub id: UserId,
    pub name: String,
    /// What their messages come from.
    pub address: String,
    /// Every address that reaches them, in lowercase.
    pub all: BTreeSet<String>,
    /// Their aliases, which they can send from too.
    pub aliases: Vec<String>,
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
    /// A group's address, which reaches everyone in it.
    Group {
        /// The group's name.
        name: String,
        members: Vec<Local>,
    },
    /// The address is this server's, but nobody has it.
    Nobody,
    /// It's on another server, at this domain, as DNS has it.
    Outside(String),
    /// It's on another server, and this one has no domain to send from.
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

/// Everyone's addresses, as they are now.
pub(crate) struct Directory {
    /// The server's own name.
    host: String,
    /// Every name it has had.
    hosts: BTreeSet<String>,
    people: BTreeMap<UserId, Known>,
    /// Every group, with its name and who's in it.
    groups: HashMap<GroupId, (String, Vec<UserId>)>,
    /// The domains that are on, the main one first.
    domains: Vec<Names>,
}

struct Known {
    user: User,
    has_password: bool,
    turned_off: bool,
}

/// Who has each address at a domain.
#[derive(Default)]
struct Names {
    domain: String,
    /// Whether its MX records send its mail here.
    receiving: bool,
    people: HashMap<String, UserId>,
    current: HashMap<UserId, String>,
    /// People's aliases.
    aliases: HashMap<String, UserId>,
    /// Groups' addresses.
    groups: HashMap<String, GroupId>,
    /// Who gets mail for addresses nobody has, if anyone.
    catch_all: Option<UserId>,
}

/// One address at a domain, for the admin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Assigned {
    pub person: UserId,
    /// Such as "Sam".
    pub display_name: String,
    /// What comes before the @.
    pub name: String,
}

impl Addresses {
    pub(crate) fn new(services: &Services) -> Self {
        Self {
            db: services.db.clone(),
            identity: services.identity.clone(),
            server: services.server_address.clone(),
        }
    }

    pub(crate) fn db(&self) -> &Database {
        &self.db
    }

    /// The server's own name, as addresses have it.
    pub(crate) fn host(&self) -> String {
        self.server_name().unwrap_or_else(|| UNNAMED.to_owned())
    }

    /// The server's name in DNS, once it has one.
    pub(crate) fn server_name(&self) -> Option<String> {
        self.server.borrow().as_deref().map(str::to_ascii_lowercase)
    }

    /// Follows the server's name, for work that changes with it.
    pub(crate) fn server_changes(&self) -> watch::Receiver<Option<String>> {
        self.server.clone()
    }

    /// The name this server sends to others from, such as
    /// `mail.home.example.com`.
    pub(crate) fn sender(&self) -> Option<String> {
        Some(format!("{SENDER}.{}", self.server_name()?))
    }

    /// Remembers the server's name, now that messages are about to carry
    /// it.
    pub(crate) async fn remember(&self) -> Result<(), Error> {
        let name = self.host();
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
        Ok(())
    }

    /// Everyone's addresses. Someone new gets one at each domain here, the
    /// first time anyone looks.
    pub(crate) async fn directory(&self) -> Result<Directory, ApiError> {
        let people: BTreeMap<UserId, Known> = self
            .identity
            .members()
            .await?
            .into_iter()
            .map(|member| {
                let known = Known {
                    has_password: member.has_password,
                    turned_off: member.turned_off,
                    user: member.user,
                };
                (known.user.id, known)
            })
            .collect();
        let groups: HashMap<GroupId, (String, Vec<UserId>)> = self
            .identity
            .groups()
            .await?
            .into_iter()
            .map(|group| (group.id, (group.name, group.members)))
            .collect();
        let (mut hosts, mut names) = self
            .db
            .read(|conn| {
                let hosts: BTreeSet<String> = conn
                    .prepare_cached("SELECT name FROM mail_hosts")?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()?;
                Ok::<_, Error>((hosts, names(conn)?))
            })
            .await?;
        let missing = names.iter().any(|one| {
            people.keys().any(|id| !one.current.contains_key(id))
                || one.people.values().any(|id| !people.contains_key(id))
                || one.aliases.values().any(|id| !people.contains_key(id))
                || one.groups.values().any(|id| !groups.contains_key(id))
        });
        if missing {
            let usernames = usernames(&people);
            let group_ids: HashSet<GroupId> = groups.keys().copied().collect();
            let on: Vec<String> = names.iter().map(|one| one.domain.clone()).collect();
            names = self
                .db
                .write(move |tx| {
                    for domain in on {
                        fill(tx, &domain, &usernames)?;
                    }
                    crate::aliases::forget(tx, &usernames, &group_ids)?;
                    self::names(tx)
                })
                .await
                .map_err(Error::from)?;
        }
        let host = self.host();
        hosts.insert(host.clone());
        Ok(Directory {
            host,
            hosts,
            people,
            groups,
            domains: names,
        })
    }

    /// The address `user`'s messages come from.
    pub(crate) async fn of(&self, user: &User) -> Result<Local, ApiError> {
        Ok(self.directory().await?.of(user))
    }

    /// Everyone's address at a domain, by name, whether it's on yet or not.
    pub(crate) async fn assigned(&self, domain: &str) -> Result<Vec<Assigned>, ApiError> {
        let people = self.directory().await?.people;
        let usernames = usernames(&people);
        let domain = domain.to_owned();
        let rows: Vec<(UserId, String)> = self
            .db
            .write(move |tx| {
                fill(tx, &domain, &usernames)?;
                tx.prepare_cached(
                    "SELECT person, name FROM mail_addresses WHERE domain = ?1 AND current = 1",
                )?
                .query_map([&domain], |row| {
                    Ok((UserId::from_uuid(row.get(0)?), row.get(1)?))
                })?
                .collect::<rusqlite::Result<_>>()
            })
            .await
            .map_err(Error::from)?;
        let mut assigned: Vec<Assigned> = rows
            .into_iter()
            .filter_map(|(person, name)| {
                let display_name = people.get(&person)?.user.display_name.clone();
                Some(Assigned {
                    person,
                    display_name,
                    name,
                })
            })
            .collect();
        assigned.sort_by_cached_key(|one| (one.display_name.to_lowercase(), one.name.clone()));
        Ok(assigned)
    }

    /// Gives people the addresses in `wanted` at a domain, and turns it on.
    /// Someone's old address goes on reaching them, until somebody else
    /// gets it.
    pub(crate) async fn assign(
        &self,
        domain: &str,
        wanted: Vec<(UserId, String)>,
    ) -> Result<(), Error> {
        let mut taken = HashSet::new();
        for (_, name) in &wanted {
            check_name(name)?;
            if !taken.insert(name.clone()) {
                return Err(Error::AddressTaken(name.clone()));
            }
        }
        let domain = domain.to_owned();
        self.db
            .write(move |tx| {
                for (_, name) in &wanted {
                    if crate::aliases::is_alias(tx, &domain, name)? {
                        return Err(Error::AliasTaken(format!("{name}@{domain}")));
                    }
                    // Someone who isn't in `wanted` keeps theirs.
                    let holder: Option<UserId> = tx
                        .prepare_cached(
                            "SELECT person FROM mail_addresses
                             WHERE domain = ?1 AND name = ?2 AND current = 1",
                        )?
                        .query_map((&domain, name), |row| Ok(UserId::from_uuid(row.get(0)?)))?
                        .next()
                        .transpose()?;
                    if holder.is_some_and(|holder| !wanted.iter().any(|(id, _)| *id == holder)) {
                        return Err(Error::AddressTaken(name.clone()));
                    }
                }
                for (person, _) in &wanted {
                    tx.prepare_cached(
                        "UPDATE mail_addresses SET current = 0 WHERE domain = ?1 AND person = ?2",
                    )?
                    .execute((&domain, person.as_uuid()))?;
                }
                for (person, name) in &wanted {
                    give(tx, &domain, name, *person)?;
                }
                domains::turn_on(tx, &domain)?;
                Ok(())
            })
            .await
    }
}

/// The label this server sends from, under its name.
pub(crate) const SENDER: &str = "mail";

impl Directory {
    /// Someone's account, unless it's turned off.
    pub(crate) fn user(&self, id: UserId) -> Option<User> {
        self.people
            .get(&id)
            .filter(|known| !known.turned_off)
            .map(|known| known.user.clone())
    }

    /// What comes after the @ in new messages.
    pub(crate) fn main(&self) -> &str {
        self.domains
            .first()
            .map_or(self.host.as_str(), |names| names.domain.as_str())
    }

    /// Every name after the @ where an address nobody here has goes nowhere:
    /// the server's names, and domains whose mail comes here.
    pub(crate) fn only_here(&self) -> BTreeSet<String> {
        let shared = |host: &&String| !self.domains.iter().any(|names| names.domain == **host);
        let mut only: BTreeSet<String> = self.hosts.iter().filter(shared).cloned().collect();
        only.extend(
            self.domains
                .iter()
                .filter(|names| names.receiving)
                .map(|names| names.domain.clone()),
        );
        only
    }

    /// Whether mail to `host` is this server's: one of its names, or a
    /// domain that's on.
    pub(crate) fn is_ours(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.').to_lowercase();
        self.hosts.contains(&host) || self.domains.iter().any(|names| names.domain == host)
    }

    /// The server's owner, who reads what other servers send to
    /// `postmaster@`.
    pub(crate) fn owner(&self) -> Option<Local> {
        let known = self
            .people
            .values()
            .find(|known| known.user.role == accordion_types::Role::Owner && !known.turned_off)?;
        Some(self.of(&known.user))
    }

    /// Whether mail can go to other servers: it has a domain to come from.
    pub(crate) fn sends_outside(&self) -> bool {
        !self.domains.is_empty()
    }

    pub(crate) fn of(&self, user: &User) -> Local {
        let mut all: BTreeSet<String> = self
            .hosts
            .iter()
            .map(|host| format!("{}@{host}", user.username))
            .collect();
        let mut aliases = Vec::new();
        for names in &self.domains {
            all.extend(
                names
                    .people
                    .iter()
                    .filter(|(_, person)| **person == user.id)
                    .map(|(name, _)| format!("{name}@{}", names.domain)),
            );
            let mut theirs: Vec<String> = names
                .aliases
                .iter()
                .filter(|(_, person)| **person == user.id)
                .map(|(name, _)| format!("{name}@{}", names.domain))
                .collect();
            theirs.sort();
            all.extend(theirs.iter().cloned());
            aliases.extend(theirs);
        }
        let at_domain = self.domains.first().and_then(|names| {
            let name = names.current.get(&user.id)?;
            Some(format!("{name}@{}", names.domain))
        });
        Local {
            id: user.id,
            name: user.display_name.clone(),
            address: at_domain.unwrap_or_else(|| format!("{}@{}", user.username, self.host)),
            all,
            aliases,
        }
    }

    /// Everyone who can sign in, by name.
    pub(crate) fn people(&self) -> Vec<Local> {
        let mut people: Vec<Local> = self
            .people
            .values()
            .filter(|known| known.has_password && !known.turned_off)
            .map(|known| self.of(&known.user))
            .collect();
        people.sort_by_cached_key(|one| (one.name.to_lowercase(), one.address.clone()));
        people
    }

    /// Whoever has an address, even if their account is turned off.
    fn holder(&self, name: &str, host: &str) -> Option<&Known> {
        let at_domain = self
            .domains
            .iter()
            .find(|names| names.domain == host)
            .and_then(|names| names.people.get(name).or_else(|| names.aliases.get(name)))
            .and_then(|id| self.people.get(id));
        at_domain.or_else(|| {
            self.hosts.contains(host).then(|| {
                self.people
                    .values()
                    .find(|known| known.user.username == name)
            })?
        })
    }

    /// Every address of whoever has this one, or `None` if it isn't
    /// anyone's here.
    pub(crate) fn same_person(&self, address: &str) -> Option<BTreeSet<String>> {
        let address = address.trim().to_lowercase();
        let (name, host) = address.rsplit_once('@')?;
        let known = self
            .holder(name, host)
            .or_else(|| self.holder(without_tag(name)?, host))?;
        Some(self.of(&known.user).all)
    }

    /// The names of a domain that's on, if it is.
    fn domain(&self, host: &str) -> Option<&Names> {
        self.domains.iter().find(|names| names.domain == host)
    }

    /// Where mail to exactly `name@host` goes, if someone or a group here
    /// has it.
    fn reach(&self, name: &str, host: &str) -> Option<Destination> {
        if let Some(known) = self.holder(name, host) {
            // Someone who hasn't set a password yet finds it when they do.
            // An account that's turned off takes no mail.
            return Some(match known.turned_off {
                true => Destination::Nobody,
                false => Destination::Local(self.of(&known.user)),
            });
        }
        let group = self.domain(host)?.groups.get(name)?;
        let (group_name, members) = self.groups.get(group)?;
        let members: Vec<Local> = members
            .iter()
            .filter_map(|id| self.people.get(id))
            .filter(|known| !known.turned_off)
            .map(|known| self.of(&known.user))
            .collect();
        Some(match members.is_empty() {
            true => Destination::Nobody,
            false => Destination::Group {
                name: group_name.clone(),
                members,
            },
        })
    }

    /// Who gets mail at `host` for addresses nobody has, while its mail
    /// comes here.
    fn catcher(&self, host: &str) -> Option<&Known> {
        let names = self.domain(host).filter(|names| names.receiving)?;
        self.people
            .get(&names.catch_all?)
            .filter(|known| !known.turned_off)
    }

    /// Whether `user` can send from `address` here, besides their own
    /// address on the main domain: their address at another domain, one of
    /// their aliases, or one their catch-all takes. Gives it in lowercase.
    pub(crate) fn sends_from(&self, user: UserId, address: &str) -> Option<String> {
        let address = address.trim().to_lowercase();
        let (name, host) = address.rsplit_once('@')?;
        let names = self.domain(host)?;
        let theirs = names
            .current
            .get(&user)
            .is_some_and(|current| current == name)
            || names.aliases.get(name) == Some(&user)
            || (is_address(name, host)
                && self
                    .catcher(host)
                    .is_some_and(|known| known.user.id == user)
                && self.reach(name, host).is_none()
                && without_tag(name).is_none_or(|base| self.reach(base, host).is_none()));
        theirs.then_some(address)
    }

    /// Every address `user` can choose to send from here besides their
    /// own: their address at each other domain, then their aliases.
    pub(crate) fn other_addresses(&self, user: &User) -> Vec<String> {
        let own = self.of(user);
        let mut found: Vec<String> = self
            .domains
            .iter()
            .filter_map(|names| {
                let name = names.current.get(&user.id)?;
                Some(format!("{name}@{}", names.domain))
            })
            .filter(|address| *address != own.address)
            .collect();
        found.extend(own.aliases);
        found
    }

    /// Every group address at the domains that are on, with its group's name,
    /// that reaches `user`.
    pub(crate) fn groups_of(&self, user: UserId) -> Vec<(String, String)> {
        let mut found: Vec<(String, String)> = self
            .domains
            .iter()
            .flat_map(|names| {
                names.groups.iter().filter_map(move |(name, group)| {
                    let (group_name, members) = self.groups.get(group)?;
                    members
                        .contains(&user)
                        .then(|| (format!("{name}@{}", names.domain), group_name.clone()))
                })
            })
            .collect();
        found.sort();
        found
    }

    /// Every group address at the domains that are on, with its group's
    /// name, for anyone to write to.
    pub(crate) fn group_addresses(&self) -> Vec<(String, String)> {
        let mut found: Vec<(String, String)> = self
            .domains
            .iter()
            .flat_map(|names| {
                names.groups.iter().filter_map(move |(name, group)| {
                    let (group_name, _) = self.groups.get(group)?;
                    Some((format!("{name}@{}", names.domain), group_name.clone()))
                })
            })
            .collect();
        found.sort();
        found
    }

    /// The domains where mail to an address nobody has reaches someone.
    pub(crate) fn caught(&self) -> Vec<String> {
        self.domains
            .iter()
            .filter(|names| self.catcher(&names.domain).is_some())
            .map(|names| names.domain.clone())
            .collect()
    }

    /// The domains whose catch-all reaches `user`.
    pub(crate) fn catches_for(&self, user: UserId) -> Vec<String> {
        self.domains
            .iter()
            .filter(|names| names.catch_all == Some(user))
            .map(|names| names.domain.clone())
            .collect()
    }

    /// The domains that are on, the main one first.
    pub(crate) fn domains(&self) -> Vec<String> {
        self.domains
            .iter()
            .map(|names| names.domain.clone())
            .collect()
    }

    /// Where mail to an address goes.
    pub(crate) fn find(&self, address: &str) -> Destination {
        let address = address.trim().to_lowercase();
        let Some((name, host)) = address
            .rsplit_once('@')
            .filter(|(name, host)| is_address(name, host))
        else {
            return Destination::Invalid;
        };
        let found = self
            .reach(name, host)
            .or_else(|| self.reach(without_tag(name)?, host));
        if let Some(found) = found {
            return found;
        }
        if let Some(known) = self.catcher(host) {
            return Destination::Local(self.of(&known.user));
        }
        if self.only_here().contains(host) {
            return Destination::Nobody;
        }
        // Until mail for a domain comes here, the people at it who aren't
        // on this server get theirs where they always have.
        match plain_domain(host) {
            None => Destination::Invalid,
            Some(_) if !self.sends_outside() => Destination::Elsewhere,
            Some(domain) => Destination::Outside(domain),
        }
    }
}

fn usernames(people: &BTreeMap<UserId, Known>) -> Vec<(UserId, String)> {
    people
        .values()
        .map(|known| (known.user.id, known.user.username.clone()))
        .collect()
}

/// Who has what at each domain that's on, the main one first.
fn names(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<Names>> {
    let mut found: Vec<Names> = conn
        .prepare_cached(
            "SELECT name, receiving_at IS NOT NULL, catch_all FROM mail_domains
             WHERE turned_on = 1 ORDER BY main DESC, name",
        )?
        .query_map([], |row| {
            Ok(Names {
                domain: row.get(0)?,
                receiving: row.get(1)?,
                catch_all: row.get::<_, Option<uuid::Uuid>>(2)?.map(UserId::from_uuid),
                ..Names::default()
            })
        })?
        .collect::<Result<_, _>>()?;
    for names in &mut found {
        let mut rows = conn
            .prepare_cached("SELECT name, person, current FROM mail_addresses WHERE domain = ?1")?;
        let mut rows = rows.query([&names.domain])?;
        while let Some(row) = rows.next()? {
            let (name, person): (String, _) = (row.get(0)?, UserId::from_uuid(row.get(1)?));
            if row.get(2)? {
                names.current.insert(person, name.clone());
            }
            names.people.insert(name, person);
        }
        for (name, holder) in crate::aliases::at(conn, &names.domain)? {
            match holder {
                Holder::Person(person) => {
                    names.aliases.insert(name, person);
                }
                Holder::Group(group) => {
                    names.groups.insert(name, group);
                }
            }
        }
    }
    Ok(found)
}

/// Gives everyone without an address at `domain` one: their username, or
/// with a number after it if someone has that. Addresses of deleted
/// accounts are free again.
fn fill(tx: &Transaction<'_>, domain: &str, people: &[(UserId, String)]) -> rusqlite::Result<()> {
    let mut taken = HashMap::new();
    let mut current = HashSet::new();
    let rows: Vec<(String, UserId, bool)> = tx
        .prepare_cached("SELECT name, person, current FROM mail_addresses WHERE domain = ?1")?
        .query_map([domain], |row| {
            Ok((row.get(0)?, UserId::from_uuid(row.get(1)?), row.get(2)?))
        })?
        .collect::<Result<_, _>>()?;
    let aliases: HashSet<String> = crate::aliases::at(tx, domain)?
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    for (name, person, is_current) in rows {
        if !people.iter().any(|(id, _)| *id == person) {
            tx.execute(
                "DELETE FROM mail_addresses WHERE domain = ?1 AND name = ?2",
                (domain, &name),
            )?;
            continue;
        }
        if is_current {
            current.insert(person);
        }
        taken.insert(name, person);
    }
    for (person, username) in people {
        if current.contains(person) {
            continue;
        }
        let name = std::iter::once(username.clone())
            .chain((2..).map(|number| format!("{username}{number}")))
            .find(|name| {
                !RESERVED.contains(&name.as_str())
                    && !aliases.contains(name)
                    && taken.get(name).is_none_or(|holder| holder == person)
            })
            .expect("there's always another number");
        give(tx, domain, &name, *person)?;
        taken.insert(name, *person);
    }
    Ok(())
}

/// Makes `name` the address of `person`, who has no current one.
fn give(tx: &Transaction<'_>, domain: &str, name: &str, person: UserId) -> rusqlite::Result<()> {
    tx.prepare_cached(
        "INSERT INTO mail_addresses (domain, name, person, current) VALUES (?1, ?2, ?3, 1)
         ON CONFLICT (domain, name) DO UPDATE SET person = excluded.person, current = 1",
    )?
    .execute((domain, name, person.as_uuid()))?;
    Ok(())
}

/// Checks what comes before the @ in an address someone gets. It keeps to
/// what every mail program and website takes.
pub(crate) fn check_name(name: &str) -> Result<(), Error> {
    if RESERVED.contains(&name) {
        return Err(Error::AddressReserved(name.to_owned()));
    }
    let fits = !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_".contains(&b))
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..");
    match fits {
        true => Ok(()),
        false => Err(Error::AddressName),
    }
}

/// Who has an alias or a group's address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Holder {
    Person(UserId),
    Group(GroupId),
}

/// What comes before the + in a name such as `sam+shop`, which reaches
/// whoever has `sam`.
fn without_tag(name: &str) -> Option<&str> {
    name.split_once('+')
        .map(|(base, _)| base)
        .filter(|base| !base.is_empty())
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
    use super::{check_name, is_address};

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

    #[test]
    fn checks_the_names_people_get() {
        for name in ["sam", "sam.lee", "sam-lee_2", "7"] {
            assert!(check_name(name).is_ok(), "{name}");
        }
        for name in [
            "",
            "Sam",
            ".sam",
            "sam.",
            "sam..lee",
            "sam lee",
            "sam@lee",
            "s\u{e5}m",
            "postmaster",
            "dmarc-reports",
            "sam+news",
        ] {
            assert!(check_name(name).is_err(), "{name}");
        }
    }
}
