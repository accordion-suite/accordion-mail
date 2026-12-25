//! Rules: what to do with new mail, in the order each person puts them,
//! as in Outlook (decision 44).
//!
//! A rule says which messages it's for in the words search takes, and
//! looks at the same columns the index has ([`crate::words::columns`]), so
//! it finds what a search with those words would. New mail runs through
//! the person's rules once it's been read, since only then is it known who
//! it's from: it waits in `mail_rules_waiting` until [`Rules`] gets to it.
//! Each rule that matches does what it says, and one that says to stop
//! leaves the rest alone. The bell rings after, so a message a rule
//! archived or marked read doesn't ring it.
//!
//! **Run now** puts one rule to the mail already there, through the index,
//! and never forwards.
//!
//! Forwarding sends the message on as it came, from the person's own
//! address, so the other server sees where it came from and its sender's
//! signature still holds. An address on another server has to confirm
//! first, with a code sent there, as Gmail asks. Mail in Spam, or that
//! failed the checks of where it came from, is never forwarded, and a
//! message goes to each address once, so one that comes back isn't sent
//! round again.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use accordion_core::db::Migration;
use accordion_core::db::rusqlite::types::Value;
use accordion_core::db::rusqlite::{self, Connection, OptionalExtension, Transaction};
use accordion_core::sql_now;
use accordion_core::storage::ContentHash;
use accordion_core::texts::Words;
use accordion_core::thumbnails::Thumbnails;
use accordion_module::{Services, Stopping};
use accordion_types::{MailboxId, MessageId, ThreadId, UserId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::OWNER;
use crate::addresses::{Addresses, Destination, Directory, Local};
use crate::bell::ring;
use crate::compose::Letter;
use crate::conversations::Was;
use crate::drafts::keep_details;
use crate::linked;
use crate::message::{MAX_PREVIEW, Person, Read};
use crate::store::{
    Error, Flag, Insert, Role, Store, arrange, ensure_account, hash_from, insert, label,
    next_modseq, role_id, set_flag, touch,
};
use crate::tabs::{self, Tab};
use crate::words;

pub(crate) const MIGRATION: Migration = Migration {
    version: 21,
    name: "Rules",
    sql: "
        -- Each person's rules, in their order.
        CREATE TABLE mail_rules (
            id BLOB PRIMARY KEY CHECK (length(id) = 16),
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            position INTEGER NOT NULL,
            name TEXT NOT NULL,
            turned_on INTEGER NOT NULL DEFAULT 1 CHECK (turned_on IN (0, 1)),
            -- Which messages it's for, and what it does, as JSON.
            conditions TEXT NOT NULL,
            actions TEXT NOT NULL,
            -- Whether the rules after it leave a message it matched alone.
            stop INTEGER NOT NULL DEFAULT 0 CHECK (stop IN (0, 1)),
            made_at TEXT NOT NULL
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_rules_owner ON mail_rules (owner_id, position);

        -- New messages whose rules haven't run yet, since they haven't
        -- been read.
        CREATE TABLE mail_rules_waiting (
            message_id BLOB PRIMARY KEY REFERENCES mail_messages (id) ON DELETE CASCADE,
            -- Whether it would ring the bell without rules. Rules can stop
            -- it ringing, but not make it.
            ring INTEGER NOT NULL CHECK (ring IN (0, 1))
        ) STRICT, WITHOUT ROWID;

        -- Addresses someone's rules can forward to. One on another server
        -- needs the code sent there first.
        CREATE TABLE mail_forwards (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            -- In lowercase.
            address TEXT NOT NULL,
            -- The code sent there, until it's entered.
            code TEXT,
            tries INTEGER NOT NULL DEFAULT 0,
            asked_at TEXT NOT NULL,
            confirmed_at TEXT,
            PRIMARY KEY (owner_id, address)
        ) STRICT, WITHOUT ROWID;

        -- Messages someone's rules forwarded, by where to and their
        -- Message-ID, so one that comes back isn't sent round again.
        CREATE TABLE mail_forwarded (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            key TEXT NOT NULL,
            at TEXT NOT NULL,
            PRIMARY KEY (owner_id, key)
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_forwarded_at ON mail_forwarded (at);
    ",
};

/// The most rules one person has. Outlook allows about as many.
pub(crate) const MAX_RULES: usize = 200;

/// The most addresses one person forwards to.
pub(crate) const MAX_FORWARDS: usize = 20;

/// The longest name, and the longest words for one condition, in
/// characters.
const MAX_NAME: usize = 100;
const MAX_WORDS: usize = 1000;

/// How many times a forwarding code can be tried, and for how many days.
const CODE_TRIES: u32 = 5;
const CODE_DAYS: u32 = 7;

/// How long before another code can be sent to the same address.
const ASK_AGAIN_SECONDS: u32 = 60;

/// How long a forwarded message's ID is remembered. One that comes back
/// later than that is long out of anyone's loop.
const FORWARDED_DAYS: u32 = 30;

/// How many waiting messages each look at the database fetches.
const BATCH: i64 = 50;

/// How many messages **Run now** changes in one transaction.
const RUN_BATCH: usize = 500;

/// How long to wait after something went wrong, before trying again.
const RETRY: Duration = Duration::from_secs(30);

/// One of someone's rules, as its ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuleId(Uuid);

impl RuleId {
    fn generate() -> Self {
        Self(Uuid::new_v4())
    }
}

impl std::fmt::Display for RuleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::str::FromStr for RuleId {
    type Err = uuid::Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(text).map(Self)
    }
}

/// Which messages a rule is for. Each part that's there has to match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Conditions {
    /// Words in who it's from, their name or address. Commas separate
    /// people, any of whom will do.
    pub from: String,
    /// The same, for who it's to or copied to.
    pub to: String,
    pub subject: String,
    /// Words anywhere in it, as search takes them.
    pub words: String,
    /// Words it doesn't have anywhere.
    pub without: String,
    /// Only with files attached.
    pub files: bool,
}

/// What a rule does with a message.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Actions {
    /// Out of the Inbox, into Archive.
    pub archive: bool,
    pub read: bool,
    pub star: bool,
    pub label: Option<MailboxId>,
    pub tab: Option<Tab>,
    pub trash: bool,
    /// Out of Spam, when the filter put it there.
    pub not_spam: bool,
    /// An address it's forwarded to, in lowercase.
    pub forward: Option<String>,
}

impl Actions {
    fn is_empty(&self) -> bool {
        !(self.archive
            || self.read
            || self.star
            || self.label.is_some()
            || self.tab.is_some()
            || self.trash
            || self.not_spam
            || self.forward.is_some())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    pub id: RuleId,
    pub name: String,
    pub on: bool,
    pub when: Conditions,
    pub then: Actions,
    pub stop: bool,
}

/// A rule as someone writes it.
#[derive(Clone, Debug)]
pub(crate) struct NewRule {
    pub name: String,
    pub on: bool,
    pub when: Conditions,
    pub then: Actions,
    pub stop: bool,
}

/// An address someone's rules can forward to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Forward {
    pub address: String,
    pub confirmed: bool,
    /// When the code was sent, for one that hasn't confirmed.
    pub asked_at: Option<String>,
}

/// What **Run now** did.
pub(crate) struct Ran {
    /// How many messages the rule matched.
    pub matched: usize,
    /// How they were, when there are few enough to undo.
    pub was: Option<Vec<Was>>,
}

// What a rule asks.

impl Conditions {
    fn trimmed(self) -> Self {
        Self {
            from: self.from.trim().to_owned(),
            to: self.to.trim().to_owned(),
            subject: self.subject.trim().to_owned(),
            words: self.words.trim().to_owned(),
            without: self.without.trim().to_owned(),
            files: self.files,
        }
    }

    fn is_empty(&self) -> bool {
        self.positive().is_none() && self.negative().is_none() && !self.files
    }

    /// Whether it needs a message's text, which is read in the sandbox.
    fn needs_text(&self) -> bool {
        !Words::parse(&self.words).is_empty() || !Words::parse(&self.without).is_empty()
    }

    /// What the index has to match, as an FTS5 query.
    fn positive(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(people) = anyone(&self.from) {
            parts.push(format!("(sender : ({people}))"));
        }
        if let Some(people) = anyone(&self.to) {
            parts.push(format!("(recipients : ({people}))"));
        }
        if let Some(words) = exact(&self.subject) {
            parts.push(format!("(subject : ({words}))"));
        }
        if let Some(words) = exact(&self.words) {
            parts.push(format!("({words})"));
        }
        (!parts.is_empty()).then(|| parts.join(" AND "))
    }

    /// What the index mustn't match.
    fn negative(&self) -> Option<String> {
        exact(&self.without)
    }
}

/// The words as an FTS5 query, each word whole: search matches the start
/// of the last word while someone is still typing, which a rule isn't.
pub(crate) fn exact(typed: &str) -> Option<String> {
    let words = Words::parse(typed);
    if words.is_empty() {
        return None;
    }
    let query = words.query();
    Some(query.strip_suffix('*').map_or(query.clone(), str::to_owned))
}

/// People separated by commas or semicolons, any of whom will do.
fn anyone(typed: &str) -> Option<String> {
    let people: Vec<String> = typed
        .split([',', ';'])
        .filter_map(exact)
        .map(|one| format!("({one})"))
        .collect();
    (!people.is_empty()).then(|| people.join(" OR "))
}

impl NewRule {
    /// The rule tidied, or why it can't be kept.
    fn checked(self) -> Result<Self, Error> {
        let name = self.name.trim().to_owned();
        if name.is_empty() {
            return Err(Error::Rule("Name the rule.".to_owned()));
        }
        if name.chars().count() > MAX_NAME {
            return Err(Error::Rule(format!(
                "A rule's name can be up to {MAX_NAME} characters."
            )));
        }
        let when = self.when.trimmed();
        let long = [
            &when.from,
            &when.to,
            &when.subject,
            &when.words,
            &when.without,
        ]
        .iter()
        .any(|words| words.chars().count() > MAX_WORDS);
        if long {
            return Err(Error::Rule(
                "That's too many words for a rule. Use fewer.".to_owned(),
            ));
        }
        if when.is_empty() {
            return Err(Error::Rule(
                "Choose which messages the rule is for.".to_owned(),
            ));
        }
        let mut then = self.then;
        then.forward = then
            .forward
            .map(|address| address.trim().to_lowercase())
            .filter(|address| !address.is_empty());
        if then.is_empty() {
            return Err(Error::Rule("Choose what the rule does.".to_owned()));
        }
        Ok(Self {
            name,
            when,
            then,
            ..self
        })
    }
}

// Keeping rules.

const RULE_COLUMNS: &str = "id, name, turned_on, conditions, actions, stop";

fn rule_from(row: &rusqlite::Row<'_>) -> rusqlite::Result<Rule> {
    let when: String = row.get(3)?;
    let then: String = row.get(4)?;
    Ok(Rule {
        id: RuleId(row.get(0)?),
        name: row.get(1)?,
        on: row.get(2)?,
        // A newer server's rule that this one can't read does nothing.
        when: serde_json::from_str(&when).unwrap_or_default(),
        then: serde_json::from_str(&then).unwrap_or_default(),
        stop: row.get(5)?,
    })
}

fn json(value: &impl Serialize) -> String {
    serde_json::to_string(value).expect("rules are JSON")
}

/// `owner`'s rules, in order.
pub(crate) fn rules_of(conn: &Connection, owner: UserId) -> Result<Vec<Rule>, Error> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {RULE_COLUMNS} FROM mail_rules WHERE owner_id = ?1 ORDER BY position, made_at"
        ))?
        .query_map([owner.as_uuid()], rule_from)?
        .collect::<Result<_, _>>()?)
}

fn rule_of(conn: &Connection, owner: UserId, id: RuleId) -> Result<Rule, Error> {
    conn.prepare_cached(&format!(
        "SELECT {RULE_COLUMNS} FROM mail_rules WHERE owner_id = ?1 AND id = ?2"
    ))?
    .query_row((owner.as_uuid(), id.0), rule_from)
    .optional()?
    .ok_or(Error::NoRule)
}

/// Whether a rule can do what it says: its label is theirs, and an address
/// it forwards to is someone here or has confirmed.
fn check_actions(
    tx: &Transaction<'_>,
    owner: UserId,
    then: &Actions,
    directory: &Directory,
) -> Result<(), Error> {
    if let Some(id) = then.label {
        label(tx, owner, id)?;
    }
    if let Some(address) = &then.forward {
        match target(directory, owner, address)? {
            Target::Here(_) => {}
            Target::Outside(_) => {
                if !confirmed(tx, owner, address)? {
                    return Err(Error::NotConfirmed(address.clone()));
                }
            }
        }
    }
    Ok(())
}

impl Store {
    pub(crate) async fn rules(&self, owner: UserId) -> Result<Vec<Rule>, Error> {
        self.db.read(move |conn| rules_of(conn, owner)).await
    }

    /// Adds a rule after `owner`'s others.
    pub(crate) async fn add_rule(
        &self,
        owner: UserId,
        new: NewRule,
        directory: Directory,
    ) -> Result<Rule, Error> {
        let new = new.checked()?;
        let rule = self
            .db
            .write(move |tx| {
                ensure_account(tx, owner)?;
                check_actions(tx, owner, &new.then, &directory)?;
                let (count, last): (i64, Option<i64>) = tx.query_row(
                    "SELECT count(*), max(position) FROM mail_rules WHERE owner_id = ?1",
                    [owner.as_uuid()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                if count.unsigned_abs() >= MAX_RULES as u64 {
                    return Err(Error::TooManyRules);
                }
                let id = RuleId::generate();
                tx.execute(
                    concat!(
                        "INSERT INTO mail_rules
                             (id, owner_id, position, name, turned_on, conditions, actions, stop,
                              made_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ",
                        sql_now!(),
                        ")"
                    ),
                    (
                        id.0,
                        owner.as_uuid(),
                        last.map_or(0, |last| last + 1),
                        &new.name,
                        new.on,
                        json(&new.when),
                        json(&new.then),
                        new.stop,
                    ),
                )?;
                rule_of(tx, owner, id)
            })
            .await?;
        self.hint(HINT, owner);
        Ok(rule)
    }

    /// Changes one of `owner`'s rules, keeping its place.
    pub(crate) async fn change_rule(
        &self,
        owner: UserId,
        id: RuleId,
        new: NewRule,
        directory: Directory,
    ) -> Result<Rule, Error> {
        let new = new.checked()?;
        let rule = self
            .db
            .write(move |tx| {
                rule_of(tx, owner, id)?;
                check_actions(tx, owner, &new.then, &directory)?;
                tx.execute(
                    "UPDATE mail_rules SET name = ?3, turned_on = ?4, conditions = ?5,
                         actions = ?6, stop = ?7
                     WHERE owner_id = ?1 AND id = ?2",
                    (
                        owner.as_uuid(),
                        id.0,
                        &new.name,
                        new.on,
                        json(&new.when),
                        json(&new.then),
                        new.stop,
                    ),
                )?;
                rule_of(tx, owner, id)
            })
            .await?;
        self.hint(HINT, owner);
        Ok(rule)
    }

    pub(crate) async fn remove_rule(&self, owner: UserId, id: RuleId) -> Result<(), Error> {
        self.db
            .write(move |tx| {
                let removed = tx.execute(
                    "DELETE FROM mail_rules WHERE owner_id = ?1 AND id = ?2",
                    (owner.as_uuid(), id.0),
                )?;
                match removed {
                    0 => Err(Error::NoRule),
                    _ => Ok(()),
                }
            })
            .await?;
        self.hint(HINT, owner);
        Ok(())
    }

    /// Puts `owner`'s rules in the order of `ids`, which has to name each
    /// of them once.
    pub(crate) async fn order_rules(&self, owner: UserId, ids: Vec<RuleId>) -> Result<(), Error> {
        self.db
            .write(move |tx| {
                let have: BTreeSet<RuleId> = rules_of(tx, owner)?
                    .into_iter()
                    .map(|rule| rule.id)
                    .collect();
                let given: BTreeSet<RuleId> = ids.iter().copied().collect();
                if have != given || given.len() != ids.len() {
                    return Err(Error::RulesChanged);
                }
                let mut place = tx.prepare_cached(
                    "UPDATE mail_rules SET position = ?3 WHERE owner_id = ?1 AND id = ?2",
                )?;
                for (position, id) in ids.iter().enumerate() {
                    place.execute((owner.as_uuid(), id.0, position as i64))?;
                }
                Ok(())
            })
            .await?;
        self.hint(HINT, owner);
        Ok(())
    }

    /// Does what one of `owner`'s rules says to the mail they already
    /// have, apart from Trash, Spam, drafts, and what's only in Sent. It
    /// never forwards. Messages whose words aren't in the index yet are
    /// left out of a rule that asks for words.
    pub(crate) async fn run_rule(&self, owner: UserId, id: RuleId) -> Result<Ran, Error> {
        let rule = self.db.read(move |conn| rule_of(conn, owner, id)).await?;
        let (positive, negative) = (rule.when.positive(), rule.when.negative());
        let indexed: Option<HashSet<MessageId>> = match (&positive, &negative) {
            (None, None) => None,
            _ => {
                let mut sql = "SELECT m.message FROM messages m WHERE m.owner = ?".to_owned();
                let mut values: Vec<Value> = vec![Value::Blob(owner.as_uuid().as_bytes().to_vec())];
                if let Some(query) = positive {
                    sql.push_str(" AND m.id IN (SELECT rowid FROM words WHERE words MATCH ?)");
                    values.push(query.into());
                }
                if let Some(query) = negative {
                    sql.push_str(" AND m.id NOT IN (SELECT rowid FROM words WHERE words MATCH ?)");
                    values.push(query.into());
                }
                Some(
                    self.index
                        .read(move |conn| {
                            conn.prepare(&sql)?
                                .query_map(rusqlite::params_from_iter(values), |row| {
                                    Ok(MessageId::from_uuid(row.get(0)?))
                                })?
                                .collect::<Result<_, _>>()
                                .map_err(Error::from)
                        })
                        .await?,
                )
            }
        };
        let files = rule.when.files;
        let ids: Vec<MessageId> = self
            .db
            .read(move |conn| {
                let found: Vec<MessageId> = conn
                    .prepare_cached(
                        "SELECT m.id FROM mail_messages m
                         WHERE m.owner_id = ?1 AND m.removed_at IS NULL AND (?2 = 0 OR m.files = 1)
                           AND NOT EXISTS (SELECT 1 FROM mail_drafts d WHERE d.message_id = m.id)
                           AND EXISTS (
                               SELECT 1 FROM mail_placements p
                               JOIN mail_mailboxes b ON b.id = p.mailbox_id
                               WHERE p.message_id = m.id
                                 AND (b.role IS NULL OR b.role IN ('inbox', 'archive', 'snoozed')))
                         ORDER BY m.received_at DESC, m.id DESC",
                    )?
                    .query_map((owner.as_uuid(), files), |row| {
                        Ok(MessageId::from_uuid(row.get(0)?))
                    })?
                    .collect::<Result<_, _>>()?;
                Ok::<_, Error>(found)
            })
            .await?
            .into_iter()
            .filter(|id| indexed.as_ref().is_none_or(|indexed| indexed.contains(id)))
            .collect();
        // Few enough to undo, as a change in a list is.
        let keep = ids.len() <= crate::conversations::MAX_CHANGED;
        let mut was = Vec::new();
        for chunk in ids.chunks(RUN_BATCH) {
            let (chunk, then) = (chunk.to_vec(), rule.then.clone());
            let changed = self
                .db
                .write(move |tx| {
                    let modseq = next_modseq(tx, owner)?;
                    let mut changed = Vec::new();
                    for id in chunk {
                        // Changed meanwhile, such as deleted for good.
                        let Some(before) = was_of(tx, owner, id)? else {
                            continue;
                        };
                        touch(tx, owner, id, modseq)?;
                        act(tx, owner, id, &then, None)?;
                        if keep {
                            changed.push(before);
                        }
                    }
                    Ok::<_, Error>(changed)
                })
                .await?;
            was.extend(changed);
        }
        if !ids.is_empty() {
            self.tell(owner);
        }
        Ok(Ran {
            matched: ids.len(),
            was: keep.then_some(was),
        })
    }
}

/// Takes a label that's about to be deleted out of `owner`'s rules. One
/// left with nothing to do is turned off.
pub(crate) fn forget_label(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MailboxId,
) -> Result<(), Error> {
    forget_in_rules(tx, owner, |then| match then.label {
        Some(label) if label == id => {
            then.label = None;
            true
        }
        _ => false,
    })
}

/// Changes what `owner`'s rules do with `change`, which says whether it
/// changed one. A rule left with nothing to do is turned off.
fn forget_in_rules(
    tx: &Transaction<'_>,
    owner: UserId,
    mut change: impl FnMut(&mut Actions) -> bool,
) -> Result<(), Error> {
    for mut rule in rules_of(tx, owner)? {
        if !change(&mut rule.then) {
            continue;
        }
        let on = rule.on && !rule.then.is_empty();
        tx.execute(
            "UPDATE mail_rules SET actions = ?3, turned_on = ?4 WHERE owner_id = ?1 AND id = ?2",
            (owner.as_uuid(), rule.id.0, json(&rule.then), on),
        )?;
    }
    Ok(())
}

/// The kind of live hint someone's open pages get when their rules or
/// the addresses they forward to change.
const HINT: &str = "mail.rules";

// Running rules on new mail.

/// Notes that a message just came for `owner`, so their rules run once
/// it's read, then the bell rings if `ring_now` says it would have, and the
/// message is still somewhere that rings. Without rules, it rings now.
pub(crate) fn arrived(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    ring_now: bool,
) -> Result<(), Error> {
    let any: bool = tx
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM mail_rules WHERE owner_id = ?1 AND turned_on = 1)",
        )?
        .query_row([owner.as_uuid()], |row| row.get(0))?;
    if any {
        tx.prepare_cached(
            "INSERT INTO mail_rules_waiting (message_id, ring) VALUES (?1, ?2)
             ON CONFLICT DO NOTHING",
        )?
        .execute((id.as_uuid(), ring_now))?;
    } else if ring_now {
        ring(tx, id)?;
    }
    Ok(())
}

/// Runs everyone's rules on their new mail, once it's been read.
pub(crate) struct Rules {
    store: Store,
    thumbnails: Thumbnails,
    addresses: Addresses,
}

/// A new message that's been read, or couldn't be.
struct Ready {
    id: MessageId,
    /// Whether it would ring without rules.
    ring: bool,
    owner: UserId,
    hash: ContentHash,
    read: Option<Read>,
    files: bool,
}

/// What a rule looks at in a message.
struct Mail<'a> {
    read: &'a Read,
    files: bool,
    /// Its text, cleaned as the index keeps it, if a rule needs it.
    text: &'a str,
}

/// What forwarding needs.
struct Forwarding<'a> {
    directory: &'a Directory,
    me: &'a Local,
    /// How the message is known, so it's forwarded once.
    key: String,
}

impl Rules {
    pub(crate) fn new(store: Store, services: &Services, addresses: Addresses) -> Self {
        Self {
            store,
            thumbnails: services.thumbnails.clone(),
            addresses,
        }
    }

    /// Runs rules on new mail until Mail stops.
    pub(crate) async fn run(self, stopping: Stopping) {
        let mut stopping = std::pin::pin!(stopping.wait());
        loop {
            let again = tokio::select! {
                again = self.round() => again.unwrap_or_else(|err| {
                    tracing::warn!(%err, "couldn't run rules on new mail");
                    true
                }),
                () = &mut stopping => return,
            };
            tokio::select! {
                () = self.store.ruled.notified() => {}
                () = async {
                    match again {
                        true => tokio::time::sleep(RETRY).await,
                        false => std::future::pending().await,
                    }
                } => {}
                () = &mut stopping => return,
            }
        }
    }

    /// Runs rules on every message that's ready once. Returns whether some
    /// are left to try again.
    async fn round(&self) -> Result<bool, Error> {
        self.store
            .db
            .write(|tx| {
                tx.execute(
                    "DELETE FROM mail_forwarded
                     WHERE at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)",
                    [format!("-{FORWARDED_DAYS} days")],
                )
            })
            .await?;
        let mut again = false;
        let mut after = None;
        loop {
            let ready = self.ready(after).await?;
            let Some(last) = ready.last() else {
                return Ok(again);
            };
            after = Some(last.id);
            for one in ready {
                let id = one.id;
                if let Err(err) = self.apply(one).await {
                    tracing::warn!(%err, message = %id, "couldn't run rules on a message");
                    again = true;
                }
            }
        }
    }

    /// The next messages that are waiting and read, after `after`.
    async fn ready(&self, after: Option<MessageId>) -> Result<Vec<Ready>, Error> {
        self.store
            .db
            .read(move |conn| {
                conn.prepare_cached(
                    "SELECT w.message_id, m.owner_id, m.blob, m.details, m.files, w.ring
                     FROM mail_rules_waiting w JOIN mail_messages m ON m.id = w.message_id
                     WHERE m.reader IS NOT NULL AND w.message_id > ?1
                     ORDER BY w.message_id LIMIT ?2",
                )?
                .query_map(
                    (
                        after
                            .map(|id| id.as_uuid().as_bytes().to_vec())
                            .unwrap_or_default(),
                        BATCH,
                    ),
                    |row| {
                        let details: Option<String> = row.get(3)?;
                        Ok(Ready {
                            id: MessageId::from_uuid(row.get(0)?),
                            owner: UserId::from_uuid(row.get(1)?),
                            hash: hash_from(row, 2)?,
                            read: details.and_then(|json| serde_json::from_str(&json).ok()),
                            files: row.get(4)?,
                            ring: row.get(5)?,
                        })
                    },
                )?
                .collect::<Result<_, _>>()
                .map_err(Error::from)
            })
            .await
    }

    /// Runs `owner`'s rules on one message, then rings the bell for it if
    /// it should.
    async fn apply(&self, one: Ready) -> Result<(), Error> {
        let Ready {
            id,
            ring,
            owner,
            hash,
            read,
            files,
        } = one;
        let rules: Vec<Rule> = self
            .store
            .rules(owner)
            .await?
            .into_iter()
            .filter(|rule| rule.on)
            .collect();
        let text = match &read {
            Some(_) if rules.iter().any(|rule| rule.when.needs_text()) => {
                match self.text(hash).await {
                    Ok(text) => words::cleaned(&text),
                    // Without it, a rule can still match what else it says.
                    Err(why) => {
                        tracing::warn!(%why, message = %id, "couldn't read a message's text for its rules");
                        String::new()
                    }
                }
            }
            _ => String::new(),
        };
        let forwards = rules.iter().any(|rule| rule.then.forward.is_some());
        let directory = match forwards {
            true => match self.addresses.directory().await {
                Ok(directory) => Some(directory),
                Err(_) => return Err(Error::Rule("The addresses couldn't be read.".to_owned())),
            },
            false => None,
        };
        let forwarded = self
            .store
            .db
            .write(move |tx| {
                let waiting = tx.execute(
                    "DELETE FROM mail_rules_waiting WHERE message_id = ?1",
                    [id.as_uuid()],
                )?;
                if waiting == 0 {
                    return Ok(false);
                }
                let me = directory
                    .as_ref()
                    .and_then(|directory| directory.user(owner).map(|user| directory.of(&user)));
                let forwarding = match (&directory, &me, &read) {
                    (Some(directory), Some(me), Some(read)) => Some(Forwarding {
                        directory,
                        me,
                        key: read.message_id.clone().unwrap_or_else(|| hash.to_string()),
                    }),
                    _ => None,
                };
                let mut forwarded = false;
                if let Some(read) = &read {
                    let mail = Mail {
                        read,
                        files,
                        text: &text,
                    };
                    let mut modseq = None;
                    for rule in &rules {
                        if !matches(&rule.when, &mail)? {
                            continue;
                        }
                        let modseq = match modseq {
                            Some(modseq) => modseq,
                            None => *modseq.insert(next_modseq(tx, owner)?),
                        };
                        touch(tx, owner, id, modseq)?;
                        forwarded |= act(tx, owner, id, &rule.then, forwarding.as_ref())?;
                        if rule.stop {
                            break;
                        }
                    }
                }
                if ring {
                    ring_if_new(tx, owner, id)?;
                }
                Ok::<_, Error>(forwarded)
            })
            .await?;
        self.store.tell(owner);
        if forwarded {
            self.store.outgoing.notify_one();
            self.store.leaving.notify_one();
        }
        Ok(())
    }

    async fn text(&self, hash: ContentHash) -> Result<String, String> {
        let contents = self
            .store
            .contents(hash)
            .await
            .map_err(|err| err.to_string())?;
        let text = self
            .thumbnails
            .run_command(&[words::COMMAND], &contents)
            .await?;
        Ok(String::from_utf8_lossy(&text).into_owned())
    }
}

thread_local! {
    /// An index of one message, made the way the real one is, to ask a
    /// rule's words of a message that isn't in the real one yet.
    static ONE: RefCell<Option<Connection>> = const { RefCell::new(None) };
}

/// Whether a message is what a rule is for.
fn matches(when: &Conditions, mail: &Mail<'_>) -> Result<bool, Error> {
    if when.files && !mail.files {
        return Ok(false);
    }
    let (positive, negative) = (when.positive(), when.negative());
    if positive.is_none() && negative.is_none() {
        return Ok(true);
    }
    ONE.with_borrow_mut(|one| -> Result<bool, Error> {
        if one.is_none() {
            *one = Some(open_one()?);
        }
        let conn: &Connection = one.as_ref().expect("it was opened above");
        conn.execute("DELETE FROM words", [])?;
        let [subject, sender, recipients, files, text] = words::columns(mail.read, mail.text);
        conn.execute(
            "INSERT INTO words (subject, sender, recipients, files, text)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            (subject, sender, recipients, files, text),
        )?;
        let found = |query: &str| -> rusqlite::Result<bool> {
            conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM words WHERE words MATCH ?1)")?
                .query_row([query], |row| row.get(0))
        };
        let has = positive.as_deref().map_or(Ok(true), found)?;
        let lacks = negative
            .as_deref()
            .map_or(Ok(true), |query| found(query).map(|yes| !yes))?;
        Ok(has && lacks)
    })
}

fn open_one() -> rusqlite::Result<Connection> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch(
        // As `words::INDEX_MIGRATIONS` makes the real one.
        "CREATE VIRTUAL TABLE words USING fts5 (
             subject, sender, recipients, files, text,
             tokenize = 'unicode61 remove_diacritics 2'
         );",
    )?;
    Ok(conn)
}

/// Does what a rule says to one of `owner`'s messages. Returns whether it
/// forwarded it, which only new mail is.
fn act(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    then: &Actions,
    forwarding: Option<&Forwarding<'_>>,
) -> Result<bool, Error> {
    let none = BTreeSet::new();
    let one = |id: MailboxId| BTreeSet::from([id]);
    let spam = role_id(tx, owner, Role::Spam)?;
    let mut in_spam = is_in(tx, id, spam)?;
    let failed = failed_checks(tx, id)?;
    // What failed the checks could be from anyone, so it stays in Spam.
    if then.not_spam && in_spam && !failed {
        let back = match linked::inbox_of(tx, id)? {
            Some(theirs) => theirs,
            None => role_id(tx, owner, Role::Inbox)?,
        };
        arrange(tx, owner, id, &one(back), &one(spam))?;
        in_spam = false;
    }
    if then.read {
        set_flag(tx, id, Flag::Seen, true)?;
    }
    if then.star {
        set_flag(tx, id, Flag::Starred, true)?;
    }
    if let Some(tab) = then.tab {
        tabs::set(tx, id, tab)?;
    }
    if then.trash {
        arrange(tx, owner, id, &one(role_id(tx, owner, Role::Trash)?), &none)?;
    } else if !in_spam {
        // A label that's gone is left out.
        if let Some(label_id) = then.label
            && label(tx, owner, label_id).is_ok()
        {
            arrange(tx, owner, id, &one(label_id), &none)?;
        }
        if then.archive && in_an_inbox(tx, owner, id)? {
            arrange(
                tx,
                owner,
                id,
                &one(role_id(tx, owner, Role::Archive)?),
                &none,
            )?;
        }
    }
    match (&then.forward, forwarding) {
        (Some(address), Some(forwarding)) if !in_spam && !failed => {
            forward(tx, owner, id, address, forwarding)
        }
        _ => Ok(false),
    }
}

/// Sends a message on to `address` as it came, unless it went there
/// before.
fn forward(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    address: &str,
    forwarding: &Forwarding<'_>,
) -> Result<bool, Error> {
    let first = tx
        .prepare_cached(concat!(
            "INSERT INTO mail_forwarded (owner_id, key, at) VALUES (?1, ?2, ",
            sql_now!(),
            ") ON CONFLICT DO NOTHING"
        ))?
        .execute((owner.as_uuid(), format!("{address} {}", forwarding.key)))?;
    if first == 0 {
        return Ok(false);
    }
    // An address that's gone or changed since the rule was made is left out.
    let Ok(target) = target(forwarding.directory, owner, address) else {
        return Ok(false);
    };
    match target {
        Target::Here(people) => {
            for person in people {
                tx.execute(
                    concat!(
                        "INSERT INTO mail_deliveries
                             (id, message_id, recipient, name, address, queued_at, next_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ",
                        sql_now!(),
                        ", ",
                        sql_now!(),
                        ")"
                    ),
                    (
                        MessageId::generate().as_uuid(),
                        id.as_uuid(),
                        person.id.as_uuid(),
                        &person.name,
                        address,
                    ),
                )?;
            }
        }
        Target::Outside(domain) => {
            if !confirmed(tx, owner, address)? {
                return Ok(false);
            }
            queue_outside(tx, id, &forwarding.me.address, address, &domain)?;
        }
    }
    Ok(true)
}

/// Puts a message of `owner`'s in the queue for another server, from
/// `sender`, whose domain signs it.
fn queue_outside(
    tx: &Transaction<'_>,
    id: MessageId,
    sender: &str,
    address: &str,
    domain: &str,
) -> Result<(), Error> {
    tx.execute(
        concat!(
            "INSERT INTO mail_outside
                 (id, message_id, sender, name, address, domain, queued_at, next_at)
             VALUES (?1, ?2, ?3, NULL, ?4, ?5, ",
            sql_now!(),
            ", ",
            sql_now!(),
            ")"
        ),
        (
            MessageId::generate().as_uuid(),
            id.as_uuid(),
            sender,
            address,
            domain,
        ),
    )?;
    Ok(())
}

/// Rings the bell for a new message, if it's unread and in an Inbox, and
/// for the main Inbox, in a tab that rings.
fn ring_if_new(tx: &Transaction<'_>, owner: UserId, id: MessageId) -> Result<(), Error> {
    let Some((seen, category)): Option<(bool, Option<String>)> = tx
        .query_row(
            "SELECT seen, category FROM mail_messages WHERE id = ?1",
            [id.as_uuid()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
    else {
        return Ok(());
    };
    if seen {
        return Ok(());
    }
    let rings = if is_in(tx, id, role_id(tx, owner, Role::Inbox)?)? {
        tabs::rings(tx, owner, Tab::of_category(category.as_deref()))?
    } else {
        let theirs = linked::inboxes(tx, owner)?;
        let mut rings = false;
        for inbox in theirs {
            rings |= is_in(tx, id, inbox)?;
        }
        rings
    };
    if rings {
        ring(tx, id)?;
    }
    Ok(())
}

fn is_in(conn: &Connection, id: MessageId, mailbox: MailboxId) -> Result<bool, Error> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM mail_placements
                            WHERE message_id = ?1 AND mailbox_id = ?2)",
        )?
        .query_row((id.as_uuid(), mailbox.as_uuid()), |row| row.get(0))?)
}

fn in_an_inbox(tx: &Transaction<'_>, owner: UserId, id: MessageId) -> Result<bool, Error> {
    let mut inboxes = linked::inboxes(tx, owner)?;
    inboxes.insert(role_id(tx, owner, Role::Inbox)?);
    for inbox in inboxes {
        if is_in(tx, id, inbox)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a message from another server failed the checks of where it
/// came from.
fn failed_checks(conn: &Connection, id: MessageId) -> Result<bool, Error> {
    Ok(conn
        .prepare_cached("SELECT verdict = 'fail' FROM mail_arrivals WHERE message_id = ?1")?
        .query_row([id.as_uuid()], |row| row.get(0))
        .optional()?
        .unwrap_or(false))
}

/// How one of `owner`'s messages is, for undoing a change. `None` if it's
/// gone.
fn was_of(tx: &Transaction<'_>, owner: UserId, id: MessageId) -> Result<Option<Was>, Error> {
    Ok(tx
        .prepare_cached(
            "SELECT m.seen, m.starred, m.category,
                    (SELECT group_concat(hex(p.mailbox_id)) FROM mail_placements p
                     WHERE p.message_id = m.id)
             FROM mail_messages m WHERE m.id = ?1 AND m.owner_id = ?2",
        )?
        .query_row((id.as_uuid(), owner.as_uuid()), |row| {
            let mailboxes: Option<String> = row.get(3)?;
            Ok(Was {
                id,
                mailboxes: crate::store::mailbox_ids(mailboxes.as_deref()),
                seen: row.get(0)?,
                starred: row.get(1)?,
                tab: Some(Tab::of_category(
                    row.get::<_, Option<String>>(2)?.as_deref(),
                )),
            })
        })
        .optional()?)
}

// Forwarding addresses.

/// Where forwarded mail goes.
enum Target {
    /// People on this server, who need no code.
    Here(Vec<Local>),
    /// Another server, at this domain.
    Outside(String),
}

/// Where `owner`'s mail to `address` would go, or why it can't.
fn target(directory: &Directory, owner: UserId, address: &str) -> Result<Target, Error> {
    let refused = |why: &str| Err(Error::Rule(why.to_owned()));
    match directory.find(address) {
        Destination::Local(local) if local.id == owner => {
            refused("That's one of your own addresses.")
        }
        Destination::Local(local) => Ok(Target::Here(vec![local])),
        Destination::Group { members, .. } => {
            let others: Vec<Local> = members
                .into_iter()
                .filter(|member| member.id != owner)
                .collect();
            match others.is_empty() {
                true => refused("Nobody else is in that group."),
                false => Ok(Target::Here(others)),
            }
        }
        Destination::Nobody => refused("Nobody here has that address."),
        Destination::Outside(domain) => Ok(Target::Outside(domain)),
        Destination::Elsewhere => refused(
            "Mail can't go to other servers until Mail has a domain. An admin can add one in \
             Settings.",
        ),
        Destination::Invalid => refused("That isn't an email address."),
    }
}

fn confirmed(conn: &Connection, owner: UserId, address: &str) -> Result<bool, Error> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM mail_forwards
                            WHERE owner_id = ?1 AND address = ?2 AND confirmed_at IS NOT NULL)",
        )?
        .query_row((owner.as_uuid(), address), |row| row.get(0))?)
}

/// A code to confirm forwarding with: nine digits, as Gmail sends.
fn new_code() -> String {
    let mut bytes = [0u8; 9];
    getrandom::fill(&mut bytes).expect("the system has random numbers");
    bytes
        .iter()
        // 250 is the most that's a multiple of 10, so every digit is as
        // likely. One byte in 42 tries again.
        .map(|byte| {
            let mut byte = *byte;
            while byte >= 250 {
                let mut again = [0u8];
                getrandom::fill(&mut again).expect("the system has random numbers");
                byte = again[0];
            }
            char::from(b'0' + byte % 10)
        })
        .collect()
}

fn forward_from(row: &rusqlite::Row<'_>) -> rusqlite::Result<Forward> {
    let confirmed: Option<String> = row.get(2)?;
    Ok(Forward {
        address: row.get(0)?,
        confirmed: confirmed.is_some(),
        asked_at: match confirmed {
            Some(_) => None,
            None => row.get(1)?,
        },
    })
}

impl Store {
    pub(crate) async fn forwards(&self, owner: UserId) -> Result<Vec<Forward>, Error> {
        self.db
            .read(move |conn| {
                Ok(conn
                    .prepare_cached(
                        "SELECT address, asked_at, confirmed_at FROM mail_forwards
                         WHERE owner_id = ?1 ORDER BY address",
                    )?
                    .query_map([owner.as_uuid()], forward_from)?
                    .collect::<Result<_, _>>()?)
            })
            .await
    }

    /// Adds an address `owner`'s rules can forward to. Someone here can
    /// have it at once. Another server gets a message with a code, which
    /// someone has to enter before anything is forwarded there.
    pub(crate) async fn add_forward(
        &self,
        owner: UserId,
        address: &str,
        directory: Directory,
    ) -> Result<Forward, Error> {
        let address = address.trim().to_lowercase();
        let target = target(&directory, owner, &address)?;
        let me = directory
            .user(owner)
            .map(|user| directory.of(&user))
            .ok_or(Error::NotFound)?;
        let forward = match target {
            Target::Here(_) => {
                let kept = address.clone();
                self.db
                    .write(move |tx| {
                        ensure_account(tx, owner)?;
                        room_for(tx, owner, &kept)?;
                        tx.execute(
                            concat!(
                                "INSERT INTO mail_forwards
                                     (owner_id, address, asked_at, confirmed_at)
                                 VALUES (?1, ?2, ",
                                sql_now!(),
                                ", ",
                                sql_now!(),
                                ") ON CONFLICT (owner_id, address) DO UPDATE
                                 SET code = NULL, confirmed_at = excluded.confirmed_at"
                            ),
                            (owner.as_uuid(), &kept),
                        )?;
                        Ok::<_, Error>(())
                    })
                    .await?;
                Forward {
                    address,
                    confirmed: true,
                    asked_at: None,
                }
            }
            Target::Outside(domain) => self.ask(owner, &me, address, domain).await?,
        };
        self.hint(HINT, owner);
        Ok(forward)
    }

    /// Sends a code to an address on another server, from `me`. The
    /// message goes in their Sent, as anything else they send does.
    async fn ask(
        &self,
        owner: UserId,
        me: &Local,
        address: String,
        domain: String,
    ) -> Result<Forward, Error> {
        let code = new_code();
        let host = me
            .address
            .rsplit_once('@')
            .map_or("localhost", |(_, host)| host)
            .to_owned();
        let id = MessageId::generate();
        let letter = Letter {
            id: format!("{}@{host}", id.as_uuid()),
            from: me.person(),
            to: vec![Person {
                name: None,
                address: address.clone(),
            }],
            subject: format!("Confirm forwarding from {}", me.address),
            text: format!(
                "{} ({}) wants to forward their mail from Accordion to this address.\n\n\
                 To say yes, enter this code in Accordion Mail's settings, or give it to them:\n\n\
                 {code}\n\n\
                 If you don't want their mail, ignore this message. Nothing is forwarded until \
                 the code is entered.\n",
                me.name, me.address
            ),
            automatic: true,
            ..Letter::default()
        };
        let read = Read {
            message_id: Some(letter.id.clone()),
            subject: letter.subject.clone(),
            thread_subject: letter.subject.clone(),
            sent_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|now| i64::try_from(now.as_secs()).ok()),
            from: vec![letter.from.clone()],
            to: letter.to.clone(),
            preview: letter
                .text
                .chars()
                .take(MAX_PREVIEW)
                .collect::<String>()
                .replace('\n', " "),
            ..Read::default()
        };
        let contents = letter.write();
        let sender = me.address.clone();
        let asked = address.clone();
        self.storage
            .store_for(
                owner,
                OWNER,
                &id.to_string(),
                &contents[..],
                move |tx, blob| {
                    ensure_account(tx, owner)?;
                    room_for(tx, owner, &asked)?;
                    let recent: Option<bool> = tx
                        .query_row(
                            "SELECT confirmed_at IS NULL
                             AND asked_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?3)
                         FROM mail_forwards WHERE owner_id = ?1 AND address = ?2",
                            (
                                owner.as_uuid(),
                                &asked,
                                format!("-{ASK_AGAIN_SECONDS} seconds"),
                            ),
                            |row| row.get(0),
                        )
                        .optional()?;
                    if recent == Some(true) {
                        return Err(Error::AskedRecently(asked.clone()));
                    }
                    let modseq = insert(
                        tx,
                        owner,
                        Insert {
                            id,
                            thread: ThreadId::generate(),
                            blob,
                            received: None,
                        },
                    )?;
                    set_flag(tx, id, Flag::Seen, true)?;
                    arrange(
                        tx,
                        owner,
                        id,
                        &BTreeSet::from([role_id(tx, owner, Role::Sent)?]),
                        &BTreeSet::new(),
                    )?;
                    keep_details(tx, id, &read)?;
                    crate::threads::join(tx, owner, id, &read, modseq)?;
                    queue_outside(tx, id, &sender, &asked, &domain)?;
                    // A new code for one that confirmed already starts over.
                    tx.execute(
                        concat!(
                            "INSERT INTO mail_forwards (owner_id, address, code, asked_at)
                         VALUES (?1, ?2, ?3, ",
                            sql_now!(),
                            ") ON CONFLICT (owner_id, address) DO UPDATE
                         SET code = excluded.code, tries = 0, asked_at = excluded.asked_at,
                             confirmed_at = NULL"
                        ),
                        (owner.as_uuid(), &asked, &code),
                    )?;
                    Ok(())
                },
            )
            .await?;
        self.leaving.notify_one();
        self.tell(owner);
        let address_now = address.clone();
        let forward = self
            .db
            .read(move |conn| {
                Ok::<_, Error>(conn.query_row(
                    "SELECT address, asked_at, confirmed_at FROM mail_forwards
                         WHERE owner_id = ?1 AND address = ?2",
                    (owner.as_uuid(), &address_now),
                    forward_from,
                )?)
            })
            .await?;
        Ok(forward)
    }

    /// Confirms forwarding to `address` with the code sent there.
    pub(crate) async fn confirm_forward(
        &self,
        owner: UserId,
        address: &str,
        code: &str,
    ) -> Result<(), Error> {
        let address = address.trim().to_lowercase();
        let code: String = code.chars().filter(char::is_ascii_digit).collect();
        let outcome = self
            .db
            .write(move |tx| {
                let found: Option<(Option<String>, u32, bool, bool)> = tx
                    .query_row(
                        "SELECT code, tries, confirmed_at IS NOT NULL,
                                asked_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?3)
                         FROM mail_forwards WHERE owner_id = ?1 AND address = ?2",
                        (owner.as_uuid(), &address, format!("-{CODE_DAYS} days")),
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()?;
                let Some((sent, tries, done, expired)) = found else {
                    return Err(Error::NoForward);
                };
                if done {
                    return Ok(Ok(()));
                }
                if tries >= CODE_TRIES {
                    return Err(Error::TooManyTries);
                }
                if expired {
                    return Err(Error::Rule(
                        "That code has expired. Send a new one.".to_owned(),
                    ));
                }
                if sent.as_deref() != Some(code.as_str()) {
                    // Counted in this transaction, so the answer has to wait
                    // until after it.
                    tx.execute(
                        "UPDATE mail_forwards SET tries = tries + 1
                         WHERE owner_id = ?1 AND address = ?2",
                        (owner.as_uuid(), &address),
                    )?;
                    return Ok(Err(Error::WrongCode(address)));
                }
                tx.execute(
                    concat!(
                        "UPDATE mail_forwards SET code = NULL, confirmed_at = ",
                        sql_now!(),
                        " WHERE owner_id = ?1 AND address = ?2"
                    ),
                    (owner.as_uuid(), &address),
                )?;
                Ok(Ok(()))
            })
            .await?;
        outcome?;
        self.hint(HINT, owner);
        Ok(())
    }

    /// Stops forwarding to `address`. Rules that forwarded there stop
    /// doing so, and one left with nothing to do is turned off.
    pub(crate) async fn remove_forward(&self, owner: UserId, address: &str) -> Result<(), Error> {
        let address = address.trim().to_lowercase();
        self.db
            .write(move |tx| {
                let removed = tx.execute(
                    "DELETE FROM mail_forwards WHERE owner_id = ?1 AND address = ?2",
                    (owner.as_uuid(), &address),
                )?;
                if removed == 0 {
                    return Err(Error::NoForward);
                }
                forget_in_rules(tx, owner, |then| match &then.forward {
                    Some(there) if *there == address => {
                        then.forward = None;
                        true
                    }
                    _ => false,
                })
            })
            .await?;
        self.hint(HINT, owner);
        Ok(())
    }
}

/// Refuses a new address once `owner` has as many as they can.
fn room_for(tx: &Transaction<'_>, owner: UserId, address: &str) -> Result<(), Error> {
    let (count, there): (i64, bool) = tx.query_row(
        "SELECT count(*), coalesce(max(address = ?2), 0) FROM mail_forwards WHERE owner_id = ?1",
        (owner.as_uuid(), address),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if !there && count.unsigned_abs() >= MAX_FORWARDS as u64 {
        return Err(Error::TooManyForwards);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(from: &str, to: &str, subject: &str) -> Read {
        Read {
            subject: subject.to_owned(),
            from: vec![Person {
                name: Some("Sam Lee".to_owned()),
                address: from.to_owned(),
            }],
            to: vec![Person {
                name: None,
                address: to.to_owned(),
            }],
            ..Read::default()
        }
    }

    fn when(change: impl FnOnce(&mut Conditions)) -> Conditions {
        let mut when = Conditions::default();
        change(&mut when);
        when
    }

    #[test]
    fn rules_match_as_search_does() {
        let read = read("news@shop.example", "alex@example.com", "Your weekly deals");
        let mail = Mail {
            read: &read,
            files: false,
            text: "Everything is half price this week.",
        };
        let yes = |when: Conditions| matches(&when, &mail).unwrap();
        assert!(yes(when(|w| w.from = "shop.example".into())));
        assert!(yes(when(|w| w.from = "Sam".into())));
        assert!(yes(when(
            |w| w.from = "kim@x.example, news@shop.example".into()
        )));
        assert!(!yes(when(|w| w.from = "kim@x.example".into())));
        // Whole words, not their starts.
        assert!(!yes(when(|w| w.from = "sho".into())));
        assert!(yes(when(|w| w.to = "alex".into())));
        assert!(!yes(when(|w| w.to = "news".into())));
        assert!(yes(when(|w| w.subject = "DEALS".into())));
        assert!(!yes(when(|w| w.subject = "price".into())));
        assert!(yes(when(|w| w.words = "half price".into())));
        assert!(yes(when(|w| w.words = "\"half price\"".into())));
        assert!(!yes(when(|w| w.words = "\"price half\"".into())));
        assert!(!yes(when(|w| w.without = "price".into())));
        assert!(yes(when(|w| w.without = "invoice".into())));
        assert!(!yes(when(|w| w.files = true)));
        // Everything has to match.
        assert!(!yes(when(|w| {
            w.from = "shop".into();
            w.subject = "invoice".into();
        })));
        assert!(yes(when(|w| {
            w.from = "shop".into();
            w.without = "invoice".into();
        })));
    }

    #[test]
    fn a_rule_needs_messages_and_something_to_do() {
        let rule = |when: Conditions, then: Actions| NewRule {
            name: " News ".into(),
            on: true,
            when,
            then,
            stop: false,
        };
        let archive = Actions {
            archive: true,
            ..Actions::default()
        };
        assert!(
            rule(Conditions::default(), archive.clone())
                .checked()
                .is_err()
        );
        assert!(
            rule(when(|w| w.from = " @ ".into()), archive.clone())
                .checked()
                .is_err()
        );
        assert!(
            rule(when(|w| w.from = "x".into()), Actions::default())
                .checked()
                .is_err()
        );
        let kept = rule(when(|w| w.files = true), archive).checked().unwrap();
        assert_eq!(kept.name, "News");
    }

    #[test]
    fn codes_are_nine_digits() {
        let code = new_code();
        assert_eq!(code.len(), 9);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
        assert_ne!(new_code(), code);
    }
}
