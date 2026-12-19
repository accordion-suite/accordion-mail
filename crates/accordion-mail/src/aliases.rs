//! Aliases, groups' addresses, and catch-alls (decision 44).
//!
//! An alias is another address at a domain that reaches someone, and that
//! they can send from. People add their own, and admins anyone's. A group
//! can have an address too, which reaches everyone in it: they each get
//! the message, and answer from their own address. A domain's catch-all
//! takes mail for addresses nobody has, for the person an admin chose,
//! once the domain's mail comes here.
//!
//! An alias's name is never anyone's address at the domain, even one they
//! had before, so mail never changes hands without someone choosing it.

use std::collections::HashSet;

use accordion_core::db::Migration;
use accordion_core::db::rusqlite::{self, Connection, OptionalExtension, Transaction};
use accordion_core::sql_now;
use accordion_types::{GroupId, UserId};

use crate::addresses::{Addresses, Holder, check_name};
use crate::store::Error;

pub(crate) const MIGRATION: Migration = Migration {
    version: 20,
    name: "Aliases and catch-alls",
    sql: "
        -- Addresses at a domain besides people's own: a person's aliases,
        -- and groups' addresses.
        CREATE TABLE mail_aliases (
            domain TEXT NOT NULL REFERENCES mail_domains (name) ON DELETE CASCADE,
            -- What comes before the @, in lowercase.
            name TEXT NOT NULL,
            person BLOB CHECK (person IS NULL OR length(person) = 16),
            group_id BLOB CHECK (group_id IS NULL OR length(group_id) = 16),
            added_at TEXT NOT NULL,
            CHECK ((person IS NULL) <> (group_id IS NULL)),
            PRIMARY KEY (domain, name)
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_aliases_person ON mail_aliases (person) WHERE person IS NOT NULL;
        CREATE INDEX mail_aliases_group ON mail_aliases (group_id) WHERE group_id IS NOT NULL;

        -- Who gets mail for addresses at the domain that nobody has.
        ALTER TABLE mail_domains ADD COLUMN catch_all BLOB
            CHECK (catch_all IS NULL OR length(catch_all) = 16);
    ",
};

/// The most aliases a person or a group can have.
pub(crate) const MAX_ALIASES: usize = 20;

/// Every alias and group address at a domain.
pub(crate) fn at(conn: &Connection, domain: &str) -> rusqlite::Result<Vec<(String, Holder)>> {
    conn.prepare_cached("SELECT name, person, group_id FROM mail_aliases WHERE domain = ?1")?
        .query_map([domain], |row| {
            let person: Option<uuid::Uuid> = row.get(1)?;
            let group: Option<uuid::Uuid> = row.get(2)?;
            let holder = match (person, group) {
                (Some(person), _) => Holder::Person(UserId::from_uuid(person)),
                (None, Some(group)) => Holder::Group(GroupId::from_uuid(group)),
                (None, None) => unreachable!("the table checks there's one"),
            };
            Ok((row.get(0)?, holder))
        })?
        .collect()
}

/// Whether `name` is an alias or a group's address at `domain`.
pub(crate) fn is_alias(conn: &Connection, domain: &str, name: &str) -> rusqlite::Result<bool> {
    conn.prepare_cached("SELECT 1 FROM mail_aliases WHERE domain = ?1 AND name = ?2")?
        .query_row((domain, name), |_| Ok(()))
        .optional()
        .map(|found| found.is_some())
}

/// Lets go of the aliases of people and groups that are gone, and of
/// catch-alls for people who are.
pub(crate) fn forget(
    tx: &Transaction<'_>,
    people: &[(UserId, String)],
    groups: &HashSet<GroupId>,
) -> rusqlite::Result<()> {
    let people: HashSet<UserId> = people.iter().map(|(id, _)| *id).collect();
    let rows: Vec<(String, String, Option<uuid::Uuid>, Option<uuid::Uuid>)> = tx
        .prepare_cached("SELECT domain, name, person, group_id FROM mail_aliases")?
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<Result<_, _>>()?;
    for (domain, name, person, group) in rows {
        let gone = match (person, group) {
            (Some(person), _) => !people.contains(&UserId::from_uuid(person)),
            (None, Some(group)) => !groups.contains(&GroupId::from_uuid(group)),
            (None, None) => true,
        };
        if gone {
            tx.prepare_cached("DELETE FROM mail_aliases WHERE domain = ?1 AND name = ?2")?
                .execute((&domain, &name))?;
        }
    }
    let catchers: Vec<(String, uuid::Uuid)> = tx
        .prepare_cached("SELECT name, catch_all FROM mail_domains WHERE catch_all IS NOT NULL")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (domain, person) in catchers {
        if !people.contains(&UserId::from_uuid(person)) {
            tx.prepare_cached("UPDATE mail_domains SET catch_all = NULL WHERE name = ?1")?
                .execute([&domain])?;
        }
    }
    Ok(())
}

/// One alias or group address, for the admin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Alias {
    /// What comes before the @.
    pub name: String,
    pub holder: Holder,
}

/// A domain's aliases, and its catch-all.
pub(crate) struct DomainAliases {
    pub aliases: Vec<Alias>,
    pub catch_all: Option<UserId>,
}

impl Addresses {
    /// Gives `holder` the address `name@domain`, at a domain that's on.
    pub(crate) async fn add_alias(
        &self,
        domain: &str,
        name: &str,
        holder: Holder,
    ) -> Result<(), Error> {
        let name = name.trim().to_lowercase();
        check_name(&name)?;
        let domain = domain.to_owned();
        self.db()
            .write(move |tx| {
                let on: Option<bool> = tx
                    .prepare_cached("SELECT turned_on FROM mail_domains WHERE name = ?1")?
                    .query_row([&domain], |row| row.get(0))
                    .optional()?;
                if on != Some(true) {
                    return Err(Error::NoDomain);
                }
                let address: Option<uuid::Uuid> = tx
                    .prepare_cached(
                        "SELECT person FROM mail_addresses WHERE domain = ?1 AND name = ?2",
                    )?
                    .query_row((&domain, &name), |row| row.get(0))
                    .optional()?;
                if address.is_some() || is_alias(tx, &domain, &name)? {
                    return Err(Error::AliasTaken(format!("{name}@{domain}")));
                }
                let (person, group) = match holder {
                    Holder::Person(person) => (Some(person.as_uuid()), None),
                    Holder::Group(group) => (None, Some(group.as_uuid())),
                };
                let had: i64 = tx
                    .prepare_cached(
                        "SELECT count(*) FROM mail_aliases
                         WHERE person IS ?1 AND group_id IS ?2",
                    )?
                    .query_row((person, group), |row| row.get(0))?;
                if usize::try_from(had).unwrap_or(usize::MAX) >= MAX_ALIASES {
                    return Err(Error::TooManyAliases);
                }
                tx.prepare_cached(concat!(
                    "INSERT INTO mail_aliases (domain, name, person, group_id, added_at)
                     VALUES (?1, ?2, ?3, ?4, ",
                    sql_now!(),
                    ")"
                ))?
                .execute((&domain, &name, person, group))?;
                Ok(())
            })
            .await
    }

    /// Takes an alias or group address away. With `only`, only if it's
    /// that person's alias.
    pub(crate) async fn remove_alias(
        &self,
        domain: &str,
        name: &str,
        only: Option<UserId>,
    ) -> Result<(), Error> {
        let (domain, name) = (domain.to_owned(), name.trim().to_lowercase());
        let only = only.map(|person| person.as_uuid());
        let removed = self
            .db()
            .write(move |tx| {
                tx.prepare_cached(
                    "DELETE FROM mail_aliases WHERE domain = ?1 AND name = ?2
                     AND (?3 IS NULL OR person = ?3)",
                )?
                .execute((&domain, &name, only))
            })
            .await
            .map_err(Error::from)?;
        match removed {
            0 => Err(Error::NoAlias),
            _ => Ok(()),
        }
    }

    /// A domain's aliases and group addresses, and its catch-all.
    pub(crate) async fn domain_aliases(&self, domain: &str) -> Result<DomainAliases, Error> {
        let domain = domain.to_owned();
        self.db()
            .read(move |conn| {
                let catch_all: Option<Option<uuid::Uuid>> = conn
                    .prepare_cached("SELECT catch_all FROM mail_domains WHERE name = ?1")?
                    .query_row([&domain], |row| row.get(0))
                    .optional()?;
                let catch_all = catch_all.ok_or(Error::NoDomain)?.map(UserId::from_uuid);
                let mut aliases: Vec<Alias> = at(conn, &domain)?
                    .into_iter()
                    .map(|(name, holder)| Alias { name, holder })
                    .collect();
                aliases.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(DomainAliases { aliases, catch_all })
            })
            .await
    }

    /// Has mail for addresses nobody has at `domain` reach `person`, or
    /// nobody.
    pub(crate) async fn set_catch_all(
        &self,
        domain: &str,
        person: Option<UserId>,
    ) -> Result<(), Error> {
        let domain = domain.to_owned();
        let changed = self
            .db()
            .write(move |tx| {
                tx.prepare_cached("UPDATE mail_domains SET catch_all = ?2 WHERE name = ?1")?
                    .execute((&domain, person.map(|person| person.as_uuid())))
            })
            .await
            .map_err(Error::from)?;
        match changed {
            0 => Err(Error::NoDomain),
            _ => Ok(()),
        }
    }
}
