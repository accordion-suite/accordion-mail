//! Snoozed conversations: put away until a time the person chose, then
//! back in their Inbox, at the top and unread.
//!
//! Snoozing moves a conversation's messages into the Snoozed mailbox, which
//! mail apps see as a folder, and keeps the time it's due back
//! ([`MIGRATION`]). Being in Snoozed is what counts: a time is only read
//! for conversations with messages there, so a snooze undone or ended
//! early leaves a time that does nothing. [`Snoozes`] brings conversations
//! back when they're due, and a new message in one brings it back at once
//! ([`arrived`]).

use std::collections::HashMap;
use std::time::Duration;

use accordion_core::db::rusqlite::{self, OptionalExtension, Transaction};
use accordion_core::db::{Database, Migration};
use accordion_module::Stopping;
use accordion_types::{MessageId, ThreadId, UserId};

use crate::bell::ring;
use crate::linked;
use crate::store::{Error, Flag, Role, Store, arrange_only, next_modseq, role_id, set_flag, touch};

pub(crate) const MIGRATION: Migration = Migration {
    version: 19,
    name: "Snooze conversations",
    sql: "
        -- When each snoozed conversation comes back.
        CREATE TABLE mail_snoozes (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            thread_id BLOB NOT NULL CHECK (length(thread_id) = 16),
            until TEXT NOT NULL,
            PRIMARY KEY (owner_id, thread_id)
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_snoozes_until ON mail_snoozes (until);

        -- Mailboxes can be Snoozed. Making the table again would delete
        -- every message's place with it, so this loosens its CHECK as
        -- SQLite's documentation describes, which changes nothing stored.
        -- If the text isn't found, the Snoozed mailboxes below fail the
        -- CHECK, and none of this happens.
        PRAGMA writable_schema = ON;
        UPDATE sqlite_schema
        SET sql = replace(sql, '''spam'', ''trash'')', '''spam'', ''trash'', ''snoozed'')')
        WHERE type = 'table' AND name = 'mail_mailboxes';
        PRAGMA writable_schema = RESET;
        -- Any change to the schema tells every connection to read it again.
        CREATE TABLE mail_schema_changed (x);
        DROP TABLE mail_schema_changed;

        -- Everyone who has mail gets a Snoozed mailbox, as new accounts do.
        -- A label already called Snoozed keeps its name, and the mailbox
        -- gets a name and folder no label can have.
        UPDATE mail_accounts SET uid_validity = max(uid_validity + 1, unixepoch());
        WITH new AS MATERIALIZED (
            SELECT owner_id, uid_validity, randomblob(16) AS id FROM mail_accounts
        )
        INSERT INTO mail_mailboxes
            (id, owner_id, role, name, name_key, folder, uid_validity, created_at)
        SELECT n.id, n.owner_id, 'snoozed', 'Snoozed',
               CASE WHEN EXISTS (SELECT 1 FROM mail_mailboxes b
                                 WHERE b.owner_id = n.owner_id AND b.name_key = 'snoozed')
                    THEN '/' || hex(n.id) ELSE 'snoozed' END,
               CASE WHEN EXISTS (SELECT 1 FROM mail_mailboxes b
                                 WHERE b.owner_id = n.owner_id AND b.folder = '.Snoozed')
                    THEN '.Snoozed-' || hex(n.id) ELSE '.Snoozed' END,
               n.uid_validity, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
        FROM new n;
    ",
};

/// The longest the waker sleeps without looking.
const LONGEST: Duration = Duration::from_secs(10 * 60);

/// The most conversations brought back in one go.
const BATCH: usize = 100;

/// Checks a time a conversation is to come back, as the browser wrote it,
/// and gives it as the database writes times.
pub(crate) fn until(tx: &Transaction<'_>, at: &str) -> Result<String, Error> {
    tx.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', ?1)
         WHERE julianday(?1) > julianday('now') AND julianday(?1) < julianday('now') + 366",
        [at],
        |row| row.get::<_, Option<String>>(0),
    )
    .optional()?
    .flatten()
    .ok_or(Error::SendAt)
}

/// Keeps when the conversations of these messages come back.
pub(crate) fn keep(
    tx: &Transaction<'_>,
    owner: UserId,
    messages: impl IntoIterator<Item = MessageId>,
    until: &str,
) -> Result<(), Error> {
    let mut keep = tx.prepare_cached(
        "INSERT INTO mail_snoozes (owner_id, thread_id, until)
         SELECT owner_id, thread_id, ?3 FROM mail_messages WHERE id = ?2 AND owner_id = ?1
         ON CONFLICT DO UPDATE SET until = excluded.until",
    )?;
    for id in messages {
        keep.execute((owner.as_uuid(), id.as_uuid(), until))?;
    }
    Ok(())
}

/// When each of `threads` that's snoozed comes back.
pub(crate) async fn until_of(
    db: &Database,
    owner: UserId,
    threads: Vec<ThreadId>,
) -> Result<HashMap<ThreadId, String>, Error> {
    if threads.is_empty() {
        return Ok(HashMap::new());
    }
    db.read(move |conn| {
        let mut find = conn.prepare_cached(
            "SELECT s.until FROM mail_snoozes s
             WHERE s.owner_id = ?1 AND s.thread_id = ?2 AND EXISTS (
                 SELECT 1 FROM mail_messages m INDEXED BY mail_messages_thread
                 JOIN mail_placements p ON p.message_id = m.id
                 JOIN mail_mailboxes b ON b.id = p.mailbox_id AND b.role = 'snoozed'
                 WHERE m.owner_id = s.owner_id AND m.thread_id = s.thread_id)",
        )?;
        let mut found = HashMap::new();
        for thread in threads {
            if let Some(until) = find
                .query_row((owner.as_uuid(), thread.as_uuid()), |row| {
                    row.get::<_, String>(0)
                })
                .optional()?
            {
                found.insert(thread, until);
            }
        }
        Ok(found)
    })
    .await
}

/// After a message came into an Inbox: brings back the rest of its
/// conversation, if it was snoozed.
pub(crate) fn arrived(tx: &Transaction<'_>, owner: UserId, id: MessageId) -> Result<(), Error> {
    let snoozed: Option<ThreadId> = tx
        .prepare_cached(
            "SELECT m.thread_id FROM mail_messages m WHERE m.id = ?1 AND EXISTS (
                 SELECT 1 FROM mail_messages n INDEXED BY mail_messages_thread
                 JOIN mail_placements p ON p.message_id = n.id
                 JOIN mail_mailboxes b ON b.id = p.mailbox_id AND b.role = 'snoozed'
                 WHERE n.owner_id = m.owner_id AND n.thread_id = m.thread_id)",
        )?
        .query_row([id.as_uuid()], |row| Ok(ThreadId::from_uuid(row.get(0)?)))
        .optional()?;
    if let Some(thread) = snoozed {
        wake(tx, owner, thread, false)?;
    }
    Ok(())
}

/// After a message joined a conversation: brings it back if the message
/// is in an Inbox and the conversation was snoozed.
pub(crate) fn joined(tx: &Transaction<'_>, owner: UserId, id: MessageId) -> Result<(), Error> {
    let in_inbox: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM mail_placements p
                        JOIN mail_mailboxes b ON b.id = p.mailbox_id
                        WHERE p.message_id = ?1
                          AND (b.role = 'inbox' OR b.id IN
                               (SELECT inbox_id FROM mail_linked WHERE owner_id = ?2)))",
        (id.as_uuid(), owner.as_uuid()),
        |row| row.get(0),
    )?;
    if in_inbox {
        arrived(tx, owner, id)?;
    }
    Ok(())
}

/// Moves a conversation's messages in Snoozed back to the Inbox each came
/// to. When it's because the snooze is over, the newest goes to the top,
/// unread, and rings the bell. Returns whether anything was snoozed.
pub(crate) fn wake(
    tx: &Transaction<'_>,
    owner: UserId,
    thread: ThreadId,
    due: bool,
) -> Result<bool, Error> {
    let snoozed = role_id(tx, owner, Role::Snoozed)?;
    let inbox = role_id(tx, owner, Role::Inbox)?;
    let ids: Vec<MessageId> = tx
        .prepare_cached(
            "SELECT m.id FROM mail_messages m INDEXED BY mail_messages_thread
             JOIN mail_placements p ON p.message_id = m.id AND p.mailbox_id = ?3
             WHERE m.owner_id = ?1 AND m.thread_id = ?2
             ORDER BY m.received_at, m.id",
        )?
        .query_map(
            (owner.as_uuid(), thread.as_uuid(), snoozed.as_uuid()),
            |row| Ok(MessageId::from_uuid(row.get(0)?)),
        )?
        .collect::<Result<_, _>>()?;
    let Some(&newest) = ids.last() else {
        return Ok(false);
    };
    let modseq = next_modseq(tx, owner)?;
    let mut back_to = inbox;
    for &id in &ids {
        touch(tx, owner, id, modseq)?;
        back_to = linked::inbox_of(tx, id)?.unwrap_or(inbox);
        arrange_only(tx, owner, id, &[back_to].into(), &[snoozed].into())?;
    }
    if due {
        set_flag(tx, newest, Flag::Seen, false)?;
        // Lists go by when a message came into them.
        tx.execute(
            "UPDATE mail_placements SET received_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE mailbox_id = ?1 AND message_id = ?2",
            (back_to.as_uuid(), newest.as_uuid()),
        )?;
        ring(tx, newest)?;
        tx.execute(
            "DELETE FROM mail_snoozes WHERE owner_id = ?1 AND thread_id = ?2",
            (owner.as_uuid(), thread.as_uuid()),
        )?;
    }
    Ok(true)
}

impl Store {
    /// Snoozed conversations that are due back, or have no time.
    async fn due_snoozes(&self) -> Result<Vec<(UserId, ThreadId)>, Error> {
        self.db
            .read(|conn| {
                Ok(conn
                    .prepare_cached(
                        "SELECT DISTINCT m.owner_id, m.thread_id
                         FROM mail_mailboxes b
                         JOIN mail_placements p ON p.mailbox_id = b.id
                         JOIN mail_messages m ON m.id = p.message_id
                         LEFT JOIN mail_snoozes s
                             ON s.owner_id = m.owner_id AND s.thread_id = m.thread_id
                         WHERE b.role = 'snoozed'
                           AND (s.until IS NULL
                                OR s.until <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                         LIMIT ?1",
                    )?
                    .query_map([BATCH as i64], |row| {
                        Ok((
                            UserId::from_uuid(row.get(0)?),
                            ThreadId::from_uuid(row.get(1)?),
                        ))
                    })?
                    .collect::<rusqlite::Result<_>>()?)
            })
            .await
    }

    /// Brings back one conversation whose snooze is over.
    async fn wake_due(&self, owner: UserId, thread: ThreadId) -> Result<(), Error> {
        let woke = self
            .db
            .write(move |tx| wake(tx, owner, thread, true))
            .await?;
        if woke {
            self.tell(owner);
        }
        Ok(())
    }

    /// Forgets the times that are over, and returns how long until the
    /// next one is.
    async fn next_snooze(&self) -> Result<Duration, Error> {
        let seconds: Option<f64> = self
            .db
            .write(|tx| {
                tx.execute(
                    "DELETE FROM mail_snoozes
                     WHERE until <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
                    [],
                )?;
                tx.query_row(
                    "SELECT (julianday(min(until)) - julianday('now')) * 86400 FROM mail_snoozes",
                    [],
                    |row| row.get(0),
                )
                .map_err(Error::from)
            })
            .await?;
        Ok(seconds.map_or(LONGEST, |seconds| {
            Duration::from_secs_f64(seconds.clamp(0.05, LONGEST.as_secs_f64()))
        }))
    }
}

/// Brings snoozed conversations back as they come due.
pub(crate) struct Snoozes {
    store: Store,
}

impl Snoozes {
    pub(crate) fn new(store: Store) -> Self {
        Self { store }
    }

    /// Brings conversations back as they come due, until Mail stops.
    pub(crate) async fn run(self, stopping: Stopping) {
        let mut stopping = std::pin::pin!(stopping.wait());
        loop {
            let pause = tokio::select! {
                pause = self.round() => pause.unwrap_or_else(|err| {
                    tracing::warn!(%err, "couldn't bring back snoozed conversations");
                    LONGEST
                }),
                () = &mut stopping => return,
            };
            tokio::select! {
                () = self.store.snoozes.notified() => {}
                () = tokio::time::sleep(pause) => {}
                () = &mut stopping => return,
            }
        }
    }

    async fn round(&self) -> Result<Duration, Error> {
        loop {
            let due = self.store.due_snoozes().await?;
            if due.is_empty() {
                break;
            }
            for (owner, thread) in due {
                self.store.wake_due(owner, thread).await?;
            }
        }
        self.store.next_snooze().await
    }
}

#[cfg(test)]
mod tests {
    use accordion_core::db::Database;
    use accordion_core::db::rusqlite::Connection;

    /// The mailboxes' role, name key, and folder, and how many messages
    /// each has, in order.
    fn mailboxes(conn: &Connection) -> Vec<(Option<String>, String, String, i64)> {
        conn.prepare(
            "SELECT b.role, b.name_key, b.folder,
                    (SELECT count(*) FROM mail_placements p WHERE p.mailbox_id = b.id)
             FROM mail_mailboxes b ORDER BY b.owner_id, b.created_at, b.name_key",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    #[tokio::test]
    async fn everyone_gets_a_snoozed_mailbox_and_keeps_their_mail() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("test.db")).unwrap();
        db.migrate("mail", &crate::MIGRATIONS[..18]).await.unwrap();
        // Sam has a message in Inbox and a label called Snoozed, and Kim
        // has no mail yet.
        db.write(|tx| {
            tx.execute_batch(
                "INSERT INTO mail_accounts (owner_id, uid_validity, created_at) VALUES
                     (x'01000000000000000000000000000000', 5, '2026-01-01T00:00:00.000Z'),
                     (x'02000000000000000000000000000000', 5, '2026-01-01T00:00:00.000Z');
                 INSERT INTO mail_mailboxes
                     (id, owner_id, role, name, name_key, folder, uid_validity, created_at)
                 VALUES
                     (x'a1000000000000000000000000000000', x'01000000000000000000000000000000',
                      'inbox', 'Inbox', 'inbox', '', 1, '2026-01-01T00:00:00.000Z'),
                     (x'a2000000000000000000000000000000', x'01000000000000000000000000000000',
                      NULL, 'Snoozed', 'snoozed', '.Snoozed', 2, '2026-01-02T00:00:00.000Z'),
                     (x'b1000000000000000000000000000000', x'02000000000000000000000000000000',
                      'inbox', 'Inbox', 'inbox', '', 1, '2026-01-01T00:00:00.000Z');
                 INSERT INTO mail_messages
                     (id, owner_id, thread_id, blob, size, received_at, modseq)
                 VALUES (x'c1000000000000000000000000000000', x'01000000000000000000000000000000',
                         x'd1000000000000000000000000000000', zeroblob(32), 10,
                         '2026-01-03T00:00:00.000Z', 1);
                 INSERT INTO mail_placements (mailbox_id, message_id, uid, received_at) VALUES
                     (x'a1000000000000000000000000000000', x'c1000000000000000000000000000000',
                      1, '2026-01-03T00:00:00.000Z'),
                     (x'a2000000000000000000000000000000', x'c1000000000000000000000000000000',
                      1, '2026-01-03T00:00:00.000Z');",
            )
        })
        .await
        .unwrap();

        db.migrate("mail", crate::MIGRATIONS).await.unwrap();
        let (found, keys, healthy) = db
            .write(|tx| {
                let found = mailboxes(tx);
                let keys: i64 =
                    tx.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                        row.get(0)
                    })?;
                let healthy: String =
                    tx.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
                // And a role that isn't one is still refused.
                let refused = tx.execute(
                    "UPDATE mail_mailboxes SET role = 'later' WHERE role = 'snoozed'",
                    [],
                );
                assert!(refused.is_err());
                Ok::<_, accordion_core::db::rusqlite::Error>((found, keys, healthy))
            })
            .await
            .unwrap();
        assert_eq!((keys, healthy.as_str()), (0, "ok"));
        let sam = &found[..3];
        assert_eq!(
            sam[0],
            (Some("inbox".into()), "inbox".into(), String::new(), 1)
        );
        assert_eq!(sam[1], (None, "snoozed".into(), ".Snoozed".into(), 1));
        let (role, key, folder, count) = &sam[2];
        assert_eq!((role.as_deref(), *count), (Some("snoozed"), 0));
        assert!(
            key.starts_with('/') && folder.starts_with(".Snoozed-"),
            "{key} {folder}"
        );
        let kim = &found[3..];
        assert_eq!(kim.len(), 2);
        assert_eq!(
            kim[1],
            (
                Some("snoozed".into()),
                "snoozed".into(),
                ".Snoozed".into(),
                0
            )
        );
    }
}
