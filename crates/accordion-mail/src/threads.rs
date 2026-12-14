//! Which messages belong together.
//!
//! A message names the one it replies to, and the ones before that. Mail
//! remembers every ID it has seen, with the thread it's in, so messages
//! join up in whatever order they arrive, even when one in the middle
//! never does. The subject has to match too, apart from `Re:` and the
//! like, since people reply to an old message to start something new.

use accordion_core::db::Migration;
use accordion_core::db::rusqlite::{self, Transaction};
use accordion_types::{MessageId, ThreadId, UserId};
use sha2::{Digest, Sha256};

use crate::message::Read;

pub(crate) const MIGRATION: Migration = Migration {
    version: 2,
    name: "Find threads by message ID",
    sql: "
    -- Message IDs seen in each thread, as hashes, with the subject's.
    CREATE TABLE mail_thread_keys (
        owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
        message_key BLOB NOT NULL CHECK (length(message_key) = 32),
        subject_key BLOB NOT NULL CHECK (length(subject_key) = 32),
        thread_id BLOB NOT NULL CHECK (length(thread_id) = 16),
        PRIMARY KEY (owner_id, message_key, subject_key)
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX mail_thread_keys_thread ON mail_thread_keys (thread_id);
    ",
};

/// Puts a message that was just read in its thread. When it joins threads
/// that looked separate, the oldest one takes in the others. Returns
/// whether any message's thread changed.
pub(crate) fn join(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    read: &Read,
    modseq: i64,
) -> rusqlite::Result<bool> {
    let own: ThreadId = tx.query_row(
        "SELECT thread_id FROM mail_messages WHERE id = ?1",
        [id.as_uuid()],
        |row| Ok(ThreadId::from_uuid(row.get(0)?)),
    )?;
    let subject = key(&read.thread_subject.to_lowercase());
    let keys: Vec<[u8; 32]> = read
        .message_id
        .iter()
        .chain(&read.replies_to)
        .map(|id| key(id))
        .collect();
    let mut threads = vec![own];
    {
        let mut find = tx.prepare_cached(
            "SELECT thread_id FROM mail_thread_keys
             WHERE owner_id = ?1 AND message_key = ?2 AND subject_key = ?3",
        )?;
        for key in &keys {
            let mut rows = find.query((owner.as_uuid(), &key[..], &subject[..]))?;
            if let Some(row) = rows.next()? {
                let thread = ThreadId::from_uuid(row.get(0)?);
                if !threads.contains(&thread) {
                    threads.push(thread);
                }
            }
        }
    }
    // IDs sort by when they were made.
    let oldest = *threads.iter().min().expect("there's its own");
    for thread in threads.iter().filter(|&&thread| thread != oldest) {
        tx.execute(
            "UPDATE mail_messages SET thread_id = ?3, modseq = ?4
             WHERE owner_id = ?1 AND thread_id = ?2",
            (owner.as_uuid(), thread.as_uuid(), oldest.as_uuid(), modseq),
        )?;
        tx.execute(
            "UPDATE mail_thread_keys SET thread_id = ?2 WHERE thread_id = ?1",
            (thread.as_uuid(), oldest.as_uuid()),
        )?;
    }
    let mut add = tx.prepare_cached(
        "INSERT INTO mail_thread_keys (owner_id, message_key, subject_key, thread_id)
         VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
    )?;
    for key in &keys {
        add.execute((owner.as_uuid(), &key[..], &subject[..], oldest.as_uuid()))?;
    }
    Ok(threads.len() > 1)
}

/// Forgets a thread's IDs once its last message is gone.
pub(crate) fn forget_if_empty(
    tx: &Transaction<'_>,
    owner: UserId,
    thread: ThreadId,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM mail_thread_keys WHERE thread_id = ?2
         AND NOT EXISTS (SELECT 1 FROM mail_messages WHERE owner_id = ?1 AND thread_id = ?2)",
        (owner.as_uuid(), thread.as_uuid()),
    )?;
    Ok(())
}

fn key(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}
