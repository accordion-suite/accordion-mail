//! The bell: new messages someone hasn't looked at.
//!
//! The bell isn't in core's event log, unlike Drive's and Notes' news. The
//! log keeps what it's told for a year, and a message's sender and subject
//! should go when the message does. So a message that should ring says so
//! itself, until it's read, taken out of the bell, or out of Inbox.

use accordion_core::db::Migration;
use accordion_core::db::rusqlite::Transaction;
use accordion_core::live::NOTIFICATIONS;
use accordion_types::{MessageId, UserId};

use crate::store::{
    Error, MESSAGE_COLUMN_COUNT, MESSAGE_COLUMNS, Message, Reading, Store, message_from,
};

pub(crate) const MIGRATION: Migration = Migration {
    version: 7,
    name: "Ring the bell for new messages",
    sql: "
        -- For a message in the bell: 0 until its person has opened the
        -- bell since it came, then 1.
        ALTER TABLE mail_messages ADD COLUMN bell INTEGER CHECK (bell IN (0, 1));
        CREATE INDEX mail_messages_bell ON mail_messages (owner_id, received_at)
            WHERE bell IS NOT NULL;
    ",
};

/// The most messages the bell looks at. Older ones stay in Inbox.
const MOST: usize = 100;

/// A message in the bell.
#[derive(Clone, Debug)]
pub struct Ringing {
    pub message: Message,
    /// Whether they've opened the bell since it came.
    pub seen: bool,
}

/// Puts a message that just arrived in its person's bell.
pub(crate) fn ring(tx: &Transaction<'_>, id: MessageId) -> Result<(), Error> {
    tx.execute(
        "UPDATE mail_messages SET bell = 0 WHERE id = ?1",
        [id.as_uuid()],
    )?;
    Ok(())
}

impl Store {
    /// The messages in `owner`'s bell, newest first.
    pub async fn bell(&self, owner: UserId) -> Result<Vec<Ringing>, Error> {
        self.db
            .read(move |conn| {
                let mut ringing: Vec<Ringing> = conn
                    .prepare_cached(&format!(
                        "SELECT {MESSAGE_COLUMNS}, m.bell FROM mail_messages m
                         WHERE m.owner_id = ?1 AND m.bell IS NOT NULL AND m.seen = 0
                           AND EXISTS (SELECT 1 FROM mail_placements p
                                       JOIN mail_mailboxes b ON b.id = p.mailbox_id
                                       WHERE p.message_id = m.id
                                         AND (b.role = 'inbox' OR EXISTS (
                                             SELECT 1 FROM mail_linked l
                                             WHERE l.inbox_id = b.id)))
                         ORDER BY m.received_at DESC LIMIT ?2"
                    ))?
                    .query_map((owner.as_uuid(), MOST as i64), |row| {
                        Ok(Ringing {
                            message: message_from(row)?,
                            seen: row.get(MESSAGE_COLUMN_COUNT)?,
                        })
                    })?
                    .collect::<Result<_, _>>()?;
                // One that just came says who it's from in a moment.
                ringing.retain(|one| one.message.reading != Reading::Waiting);
                Ok(ringing)
            })
            .await
    }

    /// Notes that `owner` has opened the bell and seen `messages` in it.
    pub async fn bell_seen(&self, owner: UserId, messages: Vec<MessageId>) -> Result<(), Error> {
        self.set_bell(owner, messages, Some(1)).await
    }

    /// Takes `messages` out of `owner`'s bell. They stay unread.
    pub async fn bell_remove(&self, owner: UserId, messages: Vec<MessageId>) -> Result<(), Error> {
        self.set_bell(owner, messages, None).await
    }

    async fn set_bell(
        &self,
        owner: UserId,
        messages: Vec<MessageId>,
        to: Option<i64>,
    ) -> Result<(), Error> {
        self.db
            .write(move |tx| {
                let mut change = tx.prepare_cached(
                    "UPDATE mail_messages SET bell = ?3
                     WHERE id = ?1 AND owner_id = ?2 AND bell IS NOT NULL",
                )?;
                for id in messages {
                    change.execute((id.as_uuid(), owner.as_uuid(), to))?;
                }
                Ok::<_, Error>(())
            })
            .await?;
        // Their other windows' bells, but not their lists.
        self.hint(NOTIFICATIONS, owner);
        Ok(())
    }
}
