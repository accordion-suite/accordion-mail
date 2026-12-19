//! Conversations: what a list shows, and changing whole ones at once.
//!
//! A list is one of a person's mailboxes, everything they starred, or
//! everything, with a row for each conversation that has a message there, newest first. The
//! row tells of the whole conversation, such as their own replies, which
//! are in Sent. Messages in Trash and Spam show only in those, so deleting
//! one message of a conversation takes it out of sight.
//!
//! Every change gives back how each message was ([`Was`]), which is all
//! that undoing it takes.

use std::collections::{BTreeMap, BTreeSet};

use accordion_core::db::Migration;
use accordion_core::db::rusqlite::{Connection, Transaction, params};
use accordion_types::{MailboxId, MessageId, ThreadId, UserId};
use serde::{Deserialize, Serialize};

use crate::linked;
use crate::store::{
    Error, Flag, MESSAGE_COLUMNS, Message, Role, Store, arrange, delete, label, message_from,
    next_modseq, role_from, set_flag, touch,
};
use crate::tabs::{self, Tab};

pub(crate) const MIGRATION: Migration = Migration {
    version: 4,
    name: "Find unread and starred messages",
    sql: "
        CREATE INDEX mail_messages_unseen ON mail_messages (owner_id) WHERE seen = 0;
        CREATE INDEX mail_messages_starred ON mail_messages (owner_id, received_at, id)
            WHERE starred = 1;
    ",
};

/// The most conversations or messages one change takes.
pub const MAX_CHANGED: usize = 1000;

/// What a list shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Mailbox(MailboxId),
    Starred,
    /// Everything that isn't in Trash or Spam.
    All,
    /// Messages waiting until a time their writer chose, the soonest first.
    Scheduled,
}

/// A place in a list, for what comes after it: when the newest message a
/// conversation has in the list arrived, and its ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place(pub String, pub MessageId);

/// A conversation in a list.
#[derive(Clone, Debug)]
pub struct Conversation {
    pub id: ThreadId,
    /// Oldest first, without those the list wouldn't show.
    pub messages: Vec<Message>,
    /// When its newest message in this list arrived.
    pub at: String,
}

/// What a sidebar shows of a mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counted {
    pub id: MailboxId,
    /// `None` for a label.
    pub role: Option<Role>,
    pub name: String,
    /// How many conversations have an unread message in it, or for Drafts,
    /// how many drafts there are.
    pub count: u64,
}

/// Which messages a change is about.
#[derive(Clone, Debug)]
pub enum Chosen {
    /// Every message of these conversations that the list shows.
    Conversations(Vec<ThreadId>),
    Messages(Vec<MessageId>),
}

/// Something to do with messages. With whole conversations, each does what
/// makes sense for one, such as starring only the newest message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Read,
    Unread,
    Star,
    Unstar,
    /// Out of Inbox, and into Archive.
    Archive,
    /// To Inbox, from anywhere.
    Inbox,
    Trash,
    Spam,
    /// Out of Trash or Spam, back to where they were.
    Restore,
    Label(MailboxId),
    Unlabel(MailboxId),
    /// Into a label, and out of the list they were chosen in. The person's
    /// own messages stay in Sent and Drafts.
    Move(MailboxId),
    /// To another inbox tab: the messages in Inbox.
    Tab(Tab),
    /// Into Snoozed, out of Inbox and Archive, until a time
    /// ([`Store::snooze`]).
    Snooze,
}

/// How a message was before a change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Was {
    pub id: MessageId,
    pub mailboxes: BTreeSet<MailboxId>,
    pub seen: bool,
    pub starred: bool,
    /// Its inbox tab. Left as it is when an undo doesn't say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab: Option<Tab>,
}

/// A message, as far as choosing what to change goes.
struct Candidate {
    thread: ThreadId,
    was: Was,
    removed: bool,
}

impl Store {
    /// `owner`'s mailboxes, as the sidebar shows them: Inbox and the rest
    /// first, then their labels by name.
    pub async fn counted(&self, owner: UserId) -> Result<Vec<Counted>, Error> {
        let counts = move |conn: &Connection| -> Result<Vec<Counted>, Error> {
            let unread: BTreeMap<MailboxId, i64> = conn
                .prepare_cached(
                    "SELECT p.mailbox_id, count(DISTINCT m.thread_id)
                     FROM mail_messages m JOIN mail_placements p ON p.message_id = m.id
                     WHERE m.owner_id = ?1 AND m.seen = 0 GROUP BY p.mailbox_id",
                )?
                .query_map([owner.as_uuid()], |row| {
                    Ok((MailboxId::from_uuid(row.get(0)?), row.get(1)?))
                })?
                .collect::<Result<_, _>>()?;
            let mut mailboxes: Vec<Counted> = conn
                .prepare_cached(
                    "SELECT b.id, b.role, b.name,
                            CASE b.role WHEN 'drafts' THEN
                                (SELECT count(*) FROM mail_placements p
                                 WHERE p.mailbox_id = b.id AND NOT EXISTS (
                                     SELECT 1 FROM mail_drafts d
                                     WHERE d.message_id = p.message_id
                                       AND d.send_at IS NOT NULL))
                            END
                     FROM mail_mailboxes b WHERE b.owner_id = ?1 ORDER BY b.name_key",
                )?
                .query_map([owner.as_uuid()], |row| {
                    let id = MailboxId::from_uuid(row.get(0)?);
                    let drafts: Option<i64> = row.get(3)?;
                    Ok(Counted {
                        id,
                        role: role_from(row, 1)?,
                        name: row.get(2)?,
                        count: drafts
                            .or_else(|| unread.get(&id).copied())
                            .unwrap_or_default()
                            .unsigned_abs(),
                    })
                })?
                .collect::<Result<_, _>>()?;
            // Stable, so labels stay by name.
            mailboxes.sort_by_key(|mailbox| (mailbox.role.is_none(), mailbox.role));
            Ok(mailboxes)
        };
        let found = self.db.read(counts).await?;
        if !found.is_empty() {
            return Ok(found);
        }
        // Their first look makes the mailboxes everyone has.
        self.mailboxes(owner).await?;
        self.db.read(counts).await
    }

    /// The mailboxes everyone has, as `owner`'s.
    pub async fn roles(&self, owner: UserId) -> Result<BTreeMap<Role, MailboxId>, Error> {
        let roles = move |conn: &Connection| -> Result<BTreeMap<Role, MailboxId>, Error> {
            Ok(conn
                .prepare_cached(
                    "SELECT role, id FROM mail_mailboxes WHERE owner_id = ?1 AND role IS NOT NULL",
                )?
                .query_map([owner.as_uuid()], |row| {
                    Ok((role_from(row, 0)?, MailboxId::from_uuid(row.get(1)?)))
                })?
                .filter_map(|row| row.map(|(role, id)| Some((role?, id))).transpose())
                .collect::<Result<_, _>>()?)
        };
        let found = self.db.read(roles).await?;
        if !found.is_empty() {
            return Ok(found);
        }
        self.mailboxes(owner).await?;
        self.db.read(roles).await
    }

    /// Up to `limit` of the conversations in one of `owner`'s lists, newest
    /// first, after `after`, or with `single`, each message on its own.
    /// Returns where the rest start, if there's more.
    pub async fn conversations(
        &self,
        owner: UserId,
        view: View,
        tab: Option<Tab>,
        after: Option<Place>,
        limit: usize,
        single: bool,
    ) -> Result<(Vec<Conversation>, Option<Place>), Error> {
        self.db
            .read(move |conn| {
                // Walks from the newest message in the list, and takes the
                // ones that are the newest of their conversation there, so
                // it reads no further than it shows. Naming the index keeps
                // SQLite from going through every newer message for each,
                // which takes minutes with 100,000.
                let sql = match view {
                    View::Mailbox(_) => {
                        "SELECT m.thread_id, p.received_at, p.message_id
                         FROM mail_placements p JOIN mail_messages m ON m.id = p.message_id
                         WHERE p.mailbox_id = ?2 AND m.owner_id = ?1
                           AND (p.received_at, p.message_id) < (?3, ?4)
                           AND (?6 IS NULL
                                OR instr(?6, ',' || coalesce(m.category, 'primary') || ',') > 0)
                           AND NOT EXISTS (SELECT 1 FROM mail_drafts d
                                           WHERE d.message_id = p.message_id
                                             AND d.send_at IS NOT NULL)
                           AND (?7 OR NOT EXISTS (
                               SELECT 1 FROM mail_messages n INDEXED BY mail_messages_thread
                               CROSS JOIN mail_placements q
                                   ON q.message_id = n.id AND q.mailbox_id = p.mailbox_id
                               WHERE n.owner_id = m.owner_id AND n.thread_id = m.thread_id
                                 AND (q.received_at, q.message_id) > (p.received_at, p.message_id)))
                         ORDER BY p.received_at DESC, p.message_id DESC LIMIT ?5"
                    }
                    View::Starred => {
                        "SELECT m.thread_id, m.received_at, m.id FROM mail_messages m
                         WHERE m.owner_id = ?1 AND ?2 IS NULL AND ?6 IS NULL AND m.starred = 1
                           AND m.removed_at IS NULL AND (m.received_at, m.id) < (?3, ?4)
                           AND NOT EXISTS (SELECT 1 FROM mail_drafts d
                                           WHERE d.message_id = m.id AND d.held = 1)
                           AND (?7 OR NOT EXISTS (
                               SELECT 1 FROM mail_messages n INDEXED BY mail_messages_thread
                               WHERE n.owner_id = m.owner_id AND n.thread_id = m.thread_id
                                 AND n.starred = 1 AND n.removed_at IS NULL
                                 AND (n.received_at, n.id) > (m.received_at, m.id)))
                         ORDER BY m.received_at DESC, m.id DESC LIMIT ?5"
                    }
                    View::All => {
                        "SELECT m.thread_id, m.received_at, m.id FROM mail_messages m
                         WHERE m.owner_id = ?1 AND ?2 IS NULL AND ?6 IS NULL
                           AND m.removed_at IS NULL AND (m.received_at, m.id) < (?3, ?4)
                           AND NOT EXISTS (SELECT 1 FROM mail_drafts d
                                           WHERE d.message_id = m.id AND d.held = 1)
                           AND (?7 OR NOT EXISTS (
                               SELECT 1 FROM mail_messages n INDEXED BY mail_messages_thread
                               WHERE n.owner_id = m.owner_id AND n.thread_id = m.thread_id
                                 AND n.removed_at IS NULL
                                 AND (n.received_at, n.id) > (m.received_at, m.id)))
                         ORDER BY m.received_at DESC, m.id DESC LIMIT ?5"
                    }
                    // The soonest first, each conversation by its soonest.
                    View::Scheduled => {
                        "SELECT m.thread_id, d.send_at, m.id
                         FROM mail_drafts d JOIN mail_messages m ON m.id = d.message_id
                         WHERE m.owner_id = ?1 AND ?2 IS NULL AND ?6 IS NULL
                           AND d.send_at IS NOT NULL AND d.held = 0 AND m.removed_at IS NULL
                           AND (d.send_at, m.id) > (?3, ?4)
                           AND (?7 OR NOT EXISTS (
                               SELECT 1 FROM mail_drafts e JOIN mail_messages n ON n.id = e.message_id
                               WHERE n.owner_id = m.owner_id AND n.thread_id = m.thread_id
                                 AND e.send_at IS NOT NULL AND e.held = 0
                                 AND n.removed_at IS NULL
                                 AND (e.send_at, n.id) < (d.send_at, m.id)))
                         ORDER BY d.send_at, m.id LIMIT ?5"
                    }
                };
                let mailbox = match view {
                    View::Mailbox(id) => Some(id.as_uuid()),
                    View::Starred | View::All | View::Scheduled => None,
                };
                let (at, id) = match after {
                    Some(Place(at, id)) => (at, id.as_uuid().as_bytes().to_vec()),
                    // Sorts before every date.
                    None if view == View::Scheduled => (String::new(), Vec::new()),
                    // Sorts after every date.
                    None => ("~".to_owned(), Vec::new()),
                };
                // A tab of the Inbox: the categories it shows.
                let listed = match (view, tab) {
                    (View::Mailbox(_), Some(tab)) => {
                        Some(tabs::listed_in(tab, &tabs::shown(conn, owner)?))
                    }
                    _ => None,
                };
                let wanted = i64::try_from(limit + 1).unwrap_or(i64::MAX);
                let mut found: Vec<(ThreadId, Place)> = conn
                    .prepare_cached(sql)?
                    .query_map(
                        params![owner.as_uuid(), mailbox, at, id, wanted, listed, single],
                        |row| {
                            Ok((
                                ThreadId::from_uuid(row.get(0)?),
                                Place(row.get(1)?, MessageId::from_uuid(row.get(2)?)),
                            ))
                        },
                    )?
                    .collect::<Result<_, _>>()?;
                let more = found.len() > limit;
                found.truncate(limit);
                let next = more
                    .then(|| found.last().map(|(_, at)| at.clone()))
                    .flatten();

                let threads: Vec<ThreadId> = found.iter().map(|(id, _)| *id).collect();
                let mut messages = messages_of(conn, owner, &threads, view)?;
                // Each message on its own row has only itself.
                let conversations = found
                    .into_iter()
                    .map(|(id, Place(at, message))| Conversation {
                        id,
                        messages: match single {
                            true => messages
                                .get(&id)
                                .into_iter()
                                .flatten()
                                .filter(|one| one.id == message)
                                .cloned()
                                .collect(),
                            false => messages.remove(&id).unwrap_or_default(),
                        },
                        at,
                    })
                    .collect();
                Ok((conversations, next))
            })
            .await
    }

    /// One of `owner`'s conversations, with the messages that `view` shows,
    /// oldest first.
    pub async fn conversation(
        &self,
        owner: UserId,
        id: ThreadId,
        view: View,
    ) -> Result<Vec<Message>, Error> {
        self.db
            .read(move |conn| {
                messages_of(conn, owner, &[id], view)?
                    .remove(&id)
                    .ok_or(Error::NotFound)
            })
            .await
    }

    /// Changes messages chosen in one of `owner`'s lists, and returns how
    /// each one that changed was.
    pub async fn change(
        &self,
        owner: UserId,
        view: View,
        chosen: Chosen,
        change: Change,
    ) -> Result<Vec<Was>, Error> {
        if change == Change::Snooze {
            return Err(Error::SendAt);
        }
        self.changed(owner, view, chosen, change, None).await
    }

    /// Snoozes conversations chosen in one of `owner`'s lists until `at`,
    /// a time as the browser writes it, and returns how each message that
    /// moved was. Snoozing ones that are snoozed changes their time.
    pub async fn snooze(
        &self,
        owner: UserId,
        view: View,
        chosen: Chosen,
        at: String,
    ) -> Result<Vec<Was>, Error> {
        let was = self
            .changed(owner, view, chosen, Change::Snooze, Some(at))
            .await?;
        self.snoozes.notify_one();
        Ok(was)
    }

    async fn changed(
        &self,
        owner: UserId,
        view: View,
        chosen: Chosen,
        change: Change,
        until: Option<String>,
    ) -> Result<Vec<Was>, Error> {
        let was = self
            .db
            .write(move |tx| {
                let until = until.map(|at| crate::snooze::until(tx, &at)).transpose()?;
                let inbox = role_mailbox(tx, owner, Role::Inbox)?;
                if let Change::Label(id) | Change::Unlabel(id) | Change::Move(id) = change {
                    label(tx, owner, id)?;
                }
                let mut inboxes = linked::inboxes(tx, owner)?;
                inboxes.insert(inbox);
                let picked = pick(tx, owner, view, chosen, change, inbox, &inboxes)?;
                if picked.is_empty() {
                    return Ok(picked);
                }
                if let Some(until) = &until {
                    crate::snooze::keep(tx, owner, picked.iter().map(|was| was.id), until)?;
                }
                let modseq = next_modseq(tx, owner)?;
                let to = |role| role_mailbox(tx, owner, role).map(|id| BTreeSet::from([id]));
                let none = BTreeSet::new();
                let own = &to(Role::Sent)? | &to(Role::Drafts)?;
                let trash_and_spam = &to(Role::Trash)? | &to(Role::Spam)?;
                for was in &picked {
                    touch(tx, owner, was.id, modseq)?;
                    match change {
                        Change::Read => set_flag(tx, was.id, Flag::Seen, true)?,
                        Change::Unread => set_flag(tx, was.id, Flag::Seen, false)?,
                        Change::Star => set_flag(tx, was.id, Flag::Starred, true)?,
                        Change::Unstar => set_flag(tx, was.id, Flag::Starred, false)?,
                        Change::Archive => {
                            arrange(tx, owner, was.id, &to(Role::Archive)?, &none)?;
                        }
                        // Mail from an account elsewhere goes back to its own.
                        Change::Inbox => {
                            let back = match linked::inbox_of(tx, was.id)? {
                                Some(theirs) => BTreeSet::from([theirs]),
                                None => to(Role::Inbox)?,
                            };
                            arrange(tx, owner, was.id, &back, &trash_and_spam)?;
                        }
                        Change::Trash => arrange(tx, owner, was.id, &to(Role::Trash)?, &none)?,
                        Change::Spam => arrange(tx, owner, was.id, &to(Role::Spam)?, &none)?,
                        Change::Restore => arrange(tx, owner, was.id, &none, &trash_and_spam)?,
                        Change::Label(id) => {
                            arrange(tx, owner, was.id, &[id].into(), &none)?;
                        }
                        Change::Unlabel(id) => {
                            arrange(tx, owner, was.id, &none, &[id].into())?;
                        }
                        Change::Move(id) => {
                            let from = match view {
                                View::Mailbox(from) if from != id && !own.contains(&from) => {
                                    [from].into()
                                }
                                _ => BTreeSet::new(),
                            };
                            arrange(tx, owner, was.id, &[id].into(), &from)?;
                        }
                        Change::Tab(tab) => tabs::set(tx, was.id, tab)?,
                        Change::Snooze => {
                            arrange(tx, owner, was.id, &to(Role::Snoozed)?, &none)?;
                        }
                    }
                }
                Ok::<_, Error>(picked)
            })
            .await?;
        self.tell(owner);
        Ok(was)
    }

    /// Puts messages back as they were before a change. Labels deleted
    /// since stay gone.
    pub async fn undo(&self, owner: UserId, was: Vec<Was>) -> Result<(), Error> {
        self.db
            .write(move |tx| {
                let known: BTreeSet<MailboxId> = tx
                    .prepare_cached("SELECT id FROM mail_mailboxes WHERE owner_id = ?1")?
                    .query_map([owner.as_uuid()], |row| {
                        Ok(MailboxId::from_uuid(row.get(0)?))
                    })?
                    .collect::<Result<_, _>>()?;
                let modseq = next_modseq(tx, owner)?;
                for was in was {
                    touch(tx, owner, was.id, modseq)?;
                    set_flag(tx, was.id, Flag::Seen, was.seen)?;
                    set_flag(tx, was.id, Flag::Starred, was.starred)?;
                    if let Some(tab) = was.tab {
                        tabs::set(tx, was.id, tab)?;
                    }
                    let then = &was.mailboxes & &known;
                    if then.is_empty() {
                        continue;
                    }
                    arrange(tx, owner, was.id, &then, &(&known - &then))?;
                }
                Ok::<_, Error>(())
            })
            .await?;
        self.tell(owner);
        Ok(())
    }

    /// Deletes what was chosen in Trash or Spam for good.
    pub async fn delete_chosen(
        &self,
        owner: UserId,
        view: View,
        chosen: Chosen,
    ) -> Result<(), Error> {
        self.db
            .write(move |tx| {
                let modseq = next_modseq(tx, owner)?;
                for candidate in candidates(tx, owner, view, chosen)? {
                    touch(tx, owner, candidate.was.id, modseq)?;
                    delete(tx, candidate.was.id)?;
                }
                Ok::<_, Error>(())
            })
            .await?;
        self.tell(owner);
        Ok(())
    }

    /// Deletes everything in `owner`'s Trash or Spam for good.
    pub async fn empty(&self, owner: UserId, role: Role) -> Result<(), Error> {
        let mailbox = self.mailbox(owner, role).await?;
        loop {
            let messages: Vec<MessageId> = self
                .messages(owner, mailbox, crate::store::BATCH)
                .await?
                .into_iter()
                .map(|message| message.id)
                .collect();
            if messages.is_empty() {
                return Ok(());
            }
            self.delete(owner, &messages).await?;
        }
    }
}

/// The messages of `threads` that `view` shows, oldest first.
pub(crate) fn messages_of(
    conn: &Connection,
    owner: UserId,
    threads: &[ThreadId],
    view: View,
) -> Result<BTreeMap<ThreadId, Vec<Message>>, Error> {
    let removed = shows_removed(conn, owner, view)?;
    let mut find = conn.prepare_cached(&format!(
        "SELECT {MESSAGE_COLUMNS} FROM mail_messages m INDEXED BY mail_messages_thread
         WHERE m.owner_id = ?1 AND m.thread_id = ?2
           AND CASE WHEN ?3 IS NULL THEN m.removed_at IS NULL
               ELSE EXISTS (SELECT 1 FROM mail_placements p
                            WHERE p.mailbox_id = ?3 AND p.message_id = m.id) END
           AND NOT EXISTS (SELECT 1 FROM mail_drafts d WHERE d.message_id = m.id AND d.held = 1)
         ORDER BY m.received_at, m.id"
    ))?;
    let mut found = BTreeMap::new();
    for thread in threads {
        let messages: Vec<Message> = find
            .query_map(
                (
                    owner.as_uuid(),
                    thread.as_uuid(),
                    removed.map(|id| id.as_uuid()),
                ),
                message_from,
            )?
            .collect::<Result<_, _>>()?;
        if !messages.is_empty() {
            found.insert(*thread, messages);
        }
    }
    Ok(found)
}

/// The mailbox `view` shows, if it's Trash or Spam. A mailbox that isn't
/// `owner`'s is refused.
pub(crate) fn shows_removed(
    conn: &Connection,
    owner: UserId,
    view: View,
) -> Result<Option<MailboxId>, Error> {
    let View::Mailbox(id) = view else {
        return Ok(None);
    };
    let mut find =
        conn.prepare_cached("SELECT role FROM mail_mailboxes WHERE owner_id = ?1 AND id = ?2")?;
    let mut rows = find.query((owner.as_uuid(), id.as_uuid()))?;
    let row = rows.next()?.ok_or(Error::NoMailbox)?;
    let role = role_from(row, 0)?;
    Ok(role.is_some_and(Role::is_exclusive).then_some(id))
}

/// One of `owner`'s mailboxes that everyone has. Someone who has never had
/// mail has none.
fn role_mailbox(tx: &Transaction<'_>, owner: UserId, role: Role) -> Result<MailboxId, Error> {
    crate::store::role_id(tx, owner, role).map_err(|err| match err {
        Error::Database(_) => Error::NotFound,
        other => other,
    })
}

/// The messages that were chosen.
fn candidates(
    tx: &Transaction<'_>,
    owner: UserId,
    view: View,
    chosen: Chosen,
) -> Result<Vec<Candidate>, Error> {
    const COLUMNS: &str = "SELECT m.id, m.thread_id, m.seen, m.starred, m.removed_at IS NOT NULL,
            (SELECT group_concat(hex(p.mailbox_id)) FROM mail_placements p
             WHERE p.message_id = m.id),
            m.category
         FROM mail_messages m WHERE m.owner_id = ?1 AND ";
    let candidate = |row: &accordion_core::db::rusqlite::Row<'_>| {
        let mailboxes: Option<String> = row.get(5)?;
        Ok(Candidate {
            thread: ThreadId::from_uuid(row.get(1)?),
            was: Was {
                id: MessageId::from_uuid(row.get(0)?),
                mailboxes: crate::store::mailbox_ids(mailboxes.as_deref()),
                seen: row.get(2)?,
                starred: row.get(3)?,
                tab: Some(Tab::of_category(
                    row.get::<_, Option<String>>(6)?.as_deref(),
                )),
            },
            removed: row.get(4)?,
        })
    };
    let mut found = Vec::new();
    match chosen {
        Chosen::Messages(ids) => {
            let mut find = tx.prepare_cached(&format!("{COLUMNS} m.id = ?2"))?;
            for id in ids {
                let mut rows = find.query((owner.as_uuid(), id.as_uuid()))?;
                let row = rows.next()?.ok_or(Error::NotFound)?;
                found.push(candidate(row)?);
            }
        }
        Chosen::Conversations(ids) => {
            let removed = shows_removed(tx, owner, view)?;
            let mut find = tx.prepare_cached(&format!(
                "{COLUMNS} m.thread_id = ?2 ORDER BY m.received_at, m.id"
            ))?;
            // Scheduled's rows are their messages waiting to be sent, not
            // the rest of their conversations.
            let mut scheduled = tx.prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM mail_drafts WHERE message_id = ?1
                                AND send_at IS NOT NULL AND held = 0)",
            )?;
            for id in ids {
                let before = found.len();
                for row in find.query_map((owner.as_uuid(), id.as_uuid()), candidate)? {
                    let row = row?;
                    let shown = match removed {
                        Some(mailbox) => row.was.mailboxes.contains(&mailbox),
                        None if view == View::Scheduled => {
                            !row.removed
                                && scheduled.query_row([row.was.id.as_uuid()], |row| row.get(0))?
                        }
                        None => !row.removed,
                    };
                    if shown {
                        found.push(row);
                    }
                }
                if found.len() == before {
                    return Err(Error::NotFound);
                }
            }
        }
    }
    Ok(found)
}

/// Which of the chosen messages `change` is for.
fn pick(
    tx: &Transaction<'_>,
    owner: UserId,
    view: View,
    chosen: Chosen,
    change: Change,
    inbox: MailboxId,
    inboxes: &BTreeSet<MailboxId>,
) -> Result<Vec<Was>, Error> {
    let one_by_one = matches!(chosen, Chosen::Messages(_));
    let mut found = candidates(tx, owner, view, chosen)?;
    if !one_by_one {
        // Their own, which are in Sent and Drafts, stay out of Inbox and
        // Spam unless the conversation has nothing else.
        let own = [
            role_mailbox(tx, owner, Role::Sent)?,
            role_mailbox(tx, owner, Role::Drafts)?,
        ];
        let is_own = |one: &Candidate| own.iter().any(|id| one.was.mailboxes.contains(id));
        let newest = |found: &[Candidate]| -> BTreeSet<MessageId> {
            let last: BTreeMap<ThreadId, MessageId> =
                found.iter().map(|one| (one.thread, one.was.id)).collect();
            last.into_values().collect()
        };
        match change {
            Change::Unread | Change::Star => {
                let newest = newest(&found);
                found.retain(|one| newest.contains(&one.was.id));
            }
            Change::Archive => {
                let snoozed = role_mailbox(tx, owner, Role::Snoozed)?;
                found.retain(|one| {
                    !one.was.mailboxes.is_disjoint(inboxes) || one.was.mailboxes.contains(&snoozed)
                });
            }
            // What's in an Inbox, Archive, or Snoozed, or for a conversation
            // with only the person's own, what they sent.
            Change::Snooze => {
                let snoozed = role_mailbox(tx, owner, Role::Snoozed)?;
                let archive = role_mailbox(tx, owner, Role::Archive)?;
                let away = |one: &Candidate| {
                    !one.was.mailboxes.is_disjoint(inboxes)
                        || one.was.mailboxes.contains(&snoozed)
                        || one.was.mailboxes.contains(&archive)
                };
                let some_away: BTreeSet<ThreadId> = found
                    .iter()
                    .filter(|one| away(one))
                    .map(|one| one.thread)
                    .collect();
                found.retain(|one| {
                    away(one)
                        || (!some_away.contains(&one.thread) && one.was.mailboxes.contains(&own[0]))
                });
            }
            Change::Tab(_) => {
                found.retain(|one| one.was.mailboxes.contains(&inbox));
            }
            Change::Inbox | Change::Spam => {
                let others: BTreeSet<ThreadId> = found
                    .iter()
                    .filter(|one| !is_own(one))
                    .map(|one| one.thread)
                    .collect();
                found.retain(|one| !is_own(one) || !others.contains(&one.thread));
            }
            _ => {}
        }
    }
    found.retain(|one| match change {
        Change::Read => !one.was.seen,
        Change::Unread => one.was.seen,
        Change::Star => !one.was.starred,
        Change::Unstar => one.was.starred,
        Change::Restore => one.removed,
        Change::Unlabel(id) => one.was.mailboxes.contains(&id),
        Change::Tab(tab) => one.was.tab != Some(tab),
        _ => true,
    });
    Ok(found.into_iter().map(|one| one.was).collect())
}
