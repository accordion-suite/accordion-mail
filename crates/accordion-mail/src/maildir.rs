//! Everyone's mail as Maildirs, for any program that reads one, and for
//! leaving Accordion with nothing to export (decision 44).
//!
//! Each person has a folder under their username, laid out as Dovecot and
//! Courier do (Maildir++): Inbox is the folder itself, and every other
//! mailbox is a folder in it whose name starts with a dot. A message is in
//! the folder of each mailbox it's in, as hard links to its one stored
//! copy, with its flags in its name.
//!
//! It only ever follows the database. Each change to a message leaves a
//! row in `mail_maildir_waiting` in the same transaction, and
//! [`Maildir::run`] carries it out: it records the files it's about to
//! make, makes them, then forgets the ones it removed. Every step can be
//! done twice, so stopping at any point leaves only work to repeat.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

use accordion_core::db::rusqlite::{self, Connection, OptionalExtension, Transaction};
use accordion_core::db::{Database, Migration};
use accordion_core::identity::{self, Identity};
use accordion_core::storage::{self, ContentHash, LinkChange, LinkFolder, Storage};
use accordion_module::{Services, Stopping};
use accordion_types::{MailboxId, MessageId, UserId};

use crate::OWNER;
use crate::store::{BATCH, Error, Store, hash_from};

/// How often to look for renamed and deleted accounts, and for old
/// messages in Trash and Spam.
const TIDY_EVERY: Duration = Duration::from_secs(10 * 60);

/// How long to wait after something failed on disk, before trying again.
const RETRY: Duration = Duration::from_secs(60);

pub(crate) const MIGRATION: Migration = Migration {
    version: 3,
    name: "Keep the Maildir in step",
    sql: "
        -- Messages whose files may be behind. `change` goes up with each
        -- change, so one made while the last is carried out isn't lost.
        CREATE TABLE mail_maildir_waiting (
            message_id BLOB PRIMARY KEY CHECK (length(message_id) = 16),
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            change INTEGER NOT NULL DEFAULT 1
        ) STRICT, WITHOUT ROWID;

        -- What's on disk: each person's folder, each mailbox's folder in
        -- it, and each message's files. They outlast what they show, so
        -- it can be removed.
        CREATE TABLE mail_maildir_people (
            owner_id BLOB PRIMARY KEY CHECK (length(owner_id) = 16),
            folder TEXT NOT NULL UNIQUE
        ) STRICT, WITHOUT ROWID;
        CREATE TABLE mail_maildir_mailboxes (
            mailbox_id BLOB PRIMARY KEY CHECK (length(mailbox_id) = 16),
            owner_id BLOB NOT NULL
                REFERENCES mail_maildir_people (owner_id) ON DELETE CASCADE,
            folder TEXT NOT NULL,
            UNIQUE (owner_id, folder)
        ) STRICT, WITHOUT ROWID;
        CREATE TABLE mail_maildir_files (
            message_id BLOB NOT NULL CHECK (length(message_id) = 16),
            mailbox_id BLOB NOT NULL
                REFERENCES mail_maildir_mailboxes (mailbox_id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            PRIMARY KEY (message_id, mailbox_id, name)
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_maildir_files_mailbox ON mail_maildir_files (mailbox_id);
    ",
};

/// Notes that a message changed, for the Maildir to follow once the
/// transaction commits.
pub(crate) fn note(tx: &Transaction<'_>, owner: UserId, id: MessageId) -> rusqlite::Result<()> {
    tx.prepare_cached(
        "INSERT INTO mail_maildir_waiting (message_id, owner_id) VALUES (?1, ?2)
         ON CONFLICT (message_id) DO UPDATE SET change = change + 1",
    )?
    .execute((id.as_uuid(), owner.as_uuid()))?;
    Ok(())
}

/// The folder for a mailbox called `name`, such as `.Work.Invoices` for
/// `Work/Invoices`. Maildir++ separates nested folders with dots, so a dot
/// in a name becomes an underscore. Anything that isn't plain ASCII is
/// written in IMAP's UTF-7 (RFC 3501, section 5.1.3), as Dovecot and
/// Courier do.
pub(crate) fn folder_name(name: &str) -> String {
    let mut folder = String::from(".");
    let mut other: Vec<u16> = Vec::new();
    for c in name.chars() {
        if matches!(c, ' '..='~') {
            end_utf7(&mut folder, &mut other);
            match c {
                '/' => folder.push('.'),
                '.' => folder.push('_'),
                '&' => folder.push_str("&-"),
                c => folder.push(c),
            }
        } else {
            other.extend(c.encode_utf16(&mut [0; 2]).iter());
        }
    }
    end_utf7(&mut folder, &mut other);
    // File systems stop at 255 bytes, and a number may follow.
    if folder.len() > 240 {
        folder.truncate(240);
        // Not in the middle of a letter in UTF-7.
        if let Some(open) = folder.rfind('&')
            && !folder[open..].contains('-')
        {
            folder.truncate(open);
        }
    }
    folder
}

/// Writes the characters in `other` as one run of IMAP's UTF-7.
fn end_utf7(folder: &mut String, other: &mut Vec<u16>) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";
    if other.is_empty() {
        return;
    }
    folder.push('&');
    let (mut bits, mut count) = (0u32, 0);
    for unit in other.drain(..) {
        bits = bits << 16 | u32::from(unit);
        count += 16;
        while count >= 6 {
            count -= 6;
            folder.push(ALPHABET[(bits >> count & 63) as usize].into());
        }
        bits &= (1 << count) - 1;
    }
    if count > 0 {
        folder.push(ALPHABET[(bits << (6 - count) & 63) as usize].into());
    }
    folder.push('-');
}

/// A message's file name, with its flags after `:2,` in the order Maildir
/// asks for.
fn file_name(id: MessageId, received: i64, size: i64, flags: &str) -> String {
    format!(
        "{received}.{}.accordion,S={size}:2,{flags}",
        id.as_uuid().simple()
    )
}

#[derive(Debug, thiserror::Error)]
enum Failed {
    #[error(transparent)]
    Mail(#[from] Error),
    #[error(transparent)]
    Storage(#[from] storage::Error),
    #[error(transparent)]
    Identity(#[from] identity::Error),
}

impl From<rusqlite::Error> for Failed {
    fn from(err: rusqlite::Error) -> Self {
        Self::Mail(err.into())
    }
}

/// Keeps the Maildirs in step with the database.
pub(crate) struct Maildir {
    store: Store,
    db: Database,
    identity: Identity,
    storage: Storage,
    links: LinkFolder,
}

/// A message whose files may be behind.
struct Behind {
    id: MessageId,
    change: i64,
    /// It's in a mailbox whose folder isn't made yet, so it stays behind
    /// until the next time.
    early: bool,
    /// Its contents, or `None` once it's deleted.
    hash: Option<ContentHash>,
    /// The files it should have: mailbox and name.
    wanted: BTreeSet<(MailboxId, String)>,
    /// The files it has.
    has: BTreeSet<(MailboxId, String)>,
}

impl Maildir {
    pub(crate) fn open(store: Store, services: &Services) -> Result<Self, storage::Error> {
        Ok(Self {
            store,
            db: services.db.clone(),
            identity: services.identity.clone(),
            storage: services.storage.clone(),
            links: services.storage.link_folder(OWNER)?,
        })
    }

    /// Follows the database until Mail stops.
    pub(crate) async fn run(self, stopping: Stopping) {
        let mut stopping = std::pin::pin!(stopping.wait());
        loop {
            let round = tokio::select! {
                round = self.round() => round,
                () = &mut stopping => return,
            };
            let pause = match round {
                Ok(()) => TIDY_EVERY,
                Err(err) => {
                    tracing::warn!(%err, "couldn't bring the Maildir up to date");
                    tokio::select! {
                        () = tokio::time::sleep(RETRY) => continue,
                        () = &mut stopping => return,
                    }
                }
            };
            tokio::select! {
                () = self.store.changed.notified() => {}
                () = tokio::time::sleep(pause) => {}
                () = &mut stopping => return,
            }
        }
    }

    async fn round(&self) -> Result<(), Failed> {
        let days = self.storage.retention().await?.trash_days;
        self.store.clear_old(days).await?;
        loop {
            let people = self.people().await?;
            self.mailboxes(&people).await?;
            if !self.messages(&people).await? {
                return Ok(());
            }
        }
    }

    /// Gives each person a folder under their username, follows renames,
    /// and clears out accounts that were deleted. Returns everyone's
    /// folder.
    async fn people(&self) -> Result<HashMap<UserId, PathBuf>, Failed> {
        let (accounts, shown) = self
            .db
            .read(|conn| {
                let accounts: Vec<UserId> = conn
                    .prepare("SELECT owner_id FROM mail_accounts")?
                    .query_map([], |row| Ok(UserId::from_uuid(row.get(0)?)))?
                    .collect::<Result<_, _>>()?;
                let shown: HashMap<UserId, String> = conn
                    .prepare("SELECT owner_id, folder FROM mail_maildir_people")?
                    .query_map([], |row| Ok((UserId::from_uuid(row.get(0)?), row.get(1)?)))?
                    .collect::<Result<_, _>>()?;
                Ok::<_, Failed>((accounts, shown))
            })
            .await?;

        let mut wanted = HashMap::new();
        for owner in accounts {
            match self.identity.user(owner).await? {
                Some(user) => {
                    wanted.insert(owner, user.username);
                }
                // Storage let go of their messages with the account.
                None => {
                    self.db
                        .write(move |tx| {
                            tx.execute(
                                "DELETE FROM mail_accounts WHERE owner_id = ?1",
                                [owner.as_uuid()],
                            )
                        })
                        .await
                        .map_err(Failed::from)?;
                    // Their words go from the search index too.
                    self.store.reworded.notify_one();
                }
            }
        }
        for (owner, folder) in &shown {
            if !wanted.contains_key(owner) {
                self.links
                    .change(vec![LinkChange::Remove(folder.into())])
                    .await?;
                let owner = *owner;
                self.db
                    .write(move |tx| {
                        tx.execute(
                            "DELETE FROM mail_maildir_people WHERE owner_id = ?1",
                            [owner.as_uuid()],
                        )
                    })
                    .await
                    .map_err(Failed::from)?;
            }
        }

        // Two people may have swapped names, so everyone who changed moves
        // aside first.
        let renamed: Vec<UserId> = shown
            .iter()
            .filter(|(owner, folder)| wanted.get(owner).is_some_and(|name| name != *folder))
            .map(|(owner, _)| *owner)
            .collect();
        for owner in &renamed {
            let aside = format!(".moving-{}", owner.as_uuid().simple());
            self.move_person(*owner, &shown[owner], &aside).await?;
        }
        for owner in &renamed {
            let aside = format!(".moving-{}", owner.as_uuid().simple());
            self.move_person(*owner, &aside, &wanted[owner]).await?;
        }

        for (owner, folder) in &wanted {
            // New, or gone from the disk, as after restoring a backup.
            // Everything in it is made again.
            let on_disk = self.links.path().join(folder).is_dir();
            if !shown.contains_key(owner) || !on_disk {
                self.links
                    .change(vec![LinkChange::Remove(folder.into())])
                    .await?;
                let (owner, name) = (*owner, folder.clone());
                self.db
                    .write(move |tx| {
                        tx.execute(
                            "DELETE FROM mail_maildir_people WHERE owner_id = ?1",
                            [owner.as_uuid()],
                        )?;
                        tx.execute(
                            "INSERT INTO mail_maildir_people (owner_id, folder) VALUES (?1, ?2)",
                            (owner.as_uuid(), name),
                        )?;
                        tx.execute(
                            "INSERT INTO mail_maildir_waiting (message_id, owner_id)
                             SELECT id, owner_id FROM mail_messages WHERE owner_id = ?1
                             ON CONFLICT (message_id) DO UPDATE SET change = change + 1",
                            [owner.as_uuid()],
                        )
                    })
                    .await
                    .map_err(Failed::from)?;
            }
        }
        Ok(wanted
            .into_iter()
            .map(|(owner, folder)| (owner, folder.into()))
            .collect())
    }

    async fn move_person(&self, owner: UserId, from: &str, to: &str) -> Result<(), Failed> {
        self.links
            .change(vec![LinkChange::Move(from.into(), to.into())])
            .await?;
        let to = to.to_owned();
        self.db
            .write(move |tx| {
                tx.execute(
                    "UPDATE mail_maildir_people SET folder = ?2 WHERE owner_id = ?1",
                    (owner.as_uuid(), to),
                )
            })
            .await
            .map_err(Failed::from)?;
        Ok(())
    }

    /// Makes, renames, and removes mailboxes' folders.
    async fn mailboxes(&self, people: &HashMap<UserId, PathBuf>) -> Result<(), Failed> {
        type Folders = BTreeMap<MailboxId, (UserId, String)>;
        fn folders(conn: &Connection, sql: &str) -> Result<Folders, Failed> {
            let folders = conn
                .prepare(sql)?
                .query_map([], |row| {
                    Ok((
                        MailboxId::from_uuid(row.get(0)?),
                        (UserId::from_uuid(row.get(1)?), row.get(2)?),
                    ))
                })?
                .collect::<Result<_, _>>()?;
            Ok(folders)
        }
        let (wanted, shown) = self
            .db
            .read(|conn| {
                Ok::<_, Failed>((
                    folders(conn, "SELECT id, owner_id, folder FROM mail_mailboxes")?,
                    folders(
                        conn,
                        "SELECT mailbox_id, owner_id, folder FROM mail_maildir_mailboxes",
                    )?,
                ))
            })
            .await?;

        for (id, (owner, folder)) in &shown {
            if !wanted.contains_key(id) {
                if let Some(person) = people.get(owner) {
                    self.links
                        .change(vec![LinkChange::Remove(person.join(folder))])
                        .await?;
                }
                let id = *id;
                self.db
                    .write(move |tx| {
                        tx.execute(
                            "DELETE FROM mail_maildir_mailboxes WHERE mailbox_id = ?1",
                            [id.as_uuid()],
                        )
                    })
                    .await
                    .map_err(Failed::from)?;
            }
        }
        // Aside first, since one label may take another's old name.
        let renamed: Vec<MailboxId> = shown
            .iter()
            .filter(|(id, (_, folder))| wanted.get(id).is_some_and(|(_, now)| now != folder))
            .map(|(id, _)| *id)
            .collect();
        let aside = |id: MailboxId| format!(".moving-{}", id.as_uuid().simple());
        for id in &renamed {
            let (owner, folder) = &shown[id];
            if let Some(person) = people.get(owner) {
                self.move_mailbox(*id, person, folder, &aside(*id)).await?;
            }
        }
        for id in &renamed {
            let (owner, folder) = &wanted[id];
            if let Some(person) = people.get(owner) {
                self.move_mailbox(*id, person, &aside(*id), folder).await?;
            }
        }
        for (id, (owner, folder)) in &wanted {
            let Some(person) = people.get(owner) else {
                continue; // An account made since.
            };
            if !shown.contains_key(id) {
                let at = person.join(folder);
                let mut changes: Vec<LinkChange> = ["cur", "new", "tmp"]
                    .map(|inside| LinkChange::Folder(at.join(inside)))
                    .into();
                // Maildir++ marks every folder but Inbox with this file.
                if !folder.is_empty() {
                    changes.push(LinkChange::Empty(at.join("maildirfolder")));
                }
                self.links.change(changes).await?;
                let (id, owner, folder) = (*id, *owner, folder.clone());
                self.db
                    .write(move |tx| {
                        tx.execute(
                            "INSERT INTO mail_maildir_mailboxes (mailbox_id, owner_id, folder)
                             VALUES (?1, ?2, ?3)",
                            (id.as_uuid(), owner.as_uuid(), folder),
                        )
                    })
                    .await
                    .map_err(Failed::from)?;
            }
        }
        Ok(())
    }

    async fn move_mailbox(
        &self,
        id: MailboxId,
        person: &Path,
        from: &str,
        to: &str,
    ) -> Result<(), Failed> {
        self.links
            .change(vec![LinkChange::Move(person.join(from), person.join(to))])
            .await?;
        let to = to.to_owned();
        self.db
            .write(move |tx| {
                tx.execute(
                    "UPDATE mail_maildir_mailboxes SET folder = ?2 WHERE mailbox_id = ?1",
                    (id.as_uuid(), to),
                )
            })
            .await
            .map_err(Failed::from)?;
        Ok(())
    }

    /// Brings a batch of messages' files up to date. Returns whether there
    /// may be more.
    async fn messages(&self, people: &HashMap<UserId, PathBuf>) -> Result<bool, Failed> {
        // Recorded before they're made, so a file is never on disk without
        // a record of it.
        let (behind, folders, more) = self
            .db
            .write(|tx| {
                let waiting: Vec<(MessageId, i64)> = tx
                    .prepare_cached("SELECT message_id, change FROM mail_maildir_waiting LIMIT ?1")?
                    .query_map([BATCH as i64], |row| {
                        Ok((MessageId::from_uuid(row.get(0)?), row.get(1)?))
                    })?
                    .collect::<Result<_, _>>()?;
                let mut more = waiting.len() == BATCH;
                let mut behind = Vec::with_capacity(waiting.len());
                for (id, change) in waiting {
                    let message = behind_by(tx, id, change)?;
                    for (mailbox, name) in message.wanted.difference(&message.has) {
                        tx.prepare_cached(
                            "INSERT INTO mail_maildir_files (message_id, mailbox_id, name)
                             VALUES (?1, ?2, ?3)",
                        )?
                        .execute((
                            id.as_uuid(),
                            mailbox.as_uuid(),
                            name,
                        ))?;
                    }
                    more |= message.early;
                    behind.push(message);
                }
                let folders: HashMap<MailboxId, (UserId, String)> = tx
                    .prepare("SELECT mailbox_id, owner_id, folder FROM mail_maildir_mailboxes")?
                    .query_map([], |row| {
                        Ok((
                            MailboxId::from_uuid(row.get(0)?),
                            (UserId::from_uuid(row.get(1)?), row.get(2)?),
                        ))
                    })?
                    .collect::<Result<_, _>>()?;
                Ok::<_, Failed>((behind, folders, more))
            })
            .await?;
        if behind.is_empty() {
            return Ok(false);
        }

        let path = |(mailbox, name): &(MailboxId, String)| {
            let (owner, folder) = folders.get(mailbox)?;
            Some(people.get(owner)?.join(folder).join("cur").join(name))
        };
        let mut changes = Vec::new();
        for message in &behind {
            if let Some(hash) = message.hash {
                // Even ones it has, since the last try may have stopped
                // between recording a file and making it.
                for file in &message.wanted {
                    changes.extend(path(file).map(|path| LinkChange::Link(path, hash)));
                }
            }
            for file in message.has.difference(&message.wanted) {
                changes.extend(path(file).map(LinkChange::Remove));
            }
        }
        self.links.change(changes).await?;

        self.db
            .write(move |tx| {
                for message in &behind {
                    for (mailbox, name) in message.has.difference(&message.wanted) {
                        tx.prepare_cached(
                            "DELETE FROM mail_maildir_files
                             WHERE message_id = ?1 AND mailbox_id = ?2 AND name = ?3",
                        )?
                        .execute((
                            message.id.as_uuid(),
                            mailbox.as_uuid(),
                            name,
                        ))?;
                    }
                    if message.early {
                        continue;
                    }
                    tx.prepare_cached(
                        "DELETE FROM mail_maildir_waiting WHERE message_id = ?1 AND change = ?2",
                    )?
                    .execute((message.id.as_uuid(), message.change))?;
                }
                Ok::<_, Failed>(())
            })
            .await?;
        Ok(more)
    }
}

/// What files a message has, and what it should have.
fn behind_by(tx: &Transaction<'_>, id: MessageId, change: i64) -> Result<Behind, Failed> {
    let has = tx
        .prepare_cached("SELECT mailbox_id, name FROM mail_maildir_files WHERE message_id = ?1")?
        .query_map([id.as_uuid()], |row| {
            Ok((MailboxId::from_uuid(row.get(0)?), row.get(1)?))
        })?
        .collect::<Result<_, _>>()?;
    let message: Option<(ContentHash, String)> = tx
        .prepare_cached(
            "SELECT m.blob, unixepoch(m.received_at), m.size,
                    iif(m.draft, 'D', '') || iif(m.starred, 'F', '')
                    || iif(m.forwarded, 'P', '') || iif(m.answered, 'R', '')
                    || iif(m.seen, 'S', '')
             FROM mail_messages m WHERE m.id = ?1",
        )?
        .query_row([id.as_uuid()], |row| {
            let flags: String = row.get(3)?;
            Ok((
                hash_from(row, 0)?,
                file_name(id, row.get(1)?, row.get(2)?, &flags),
            ))
        })
        .optional()?;
    let Some((hash, name)) = message else {
        return Ok(Behind {
            id,
            change,
            early: false,
            hash: None,
            wanted: BTreeSet::new(),
            has,
        });
    };
    let mut wanted = BTreeSet::new();
    let mut early = false;
    let mut placements = tx.prepare_cached(
        "SELECT p.mailbox_id, b.mailbox_id IS NULL FROM mail_placements p
         LEFT JOIN mail_maildir_mailboxes b ON b.mailbox_id = p.mailbox_id
         WHERE p.message_id = ?1",
    )?;
    let mut rows = placements.query([id.as_uuid()])?;
    while let Some(row) = rows.next()? {
        match row.get(1)? {
            true => early = true,
            false => {
                wanted.insert((MailboxId::from_uuid(row.get(0)?), name.clone()));
            }
        }
    }
    Ok(Behind {
        id,
        change,
        early,
        hash: Some(hash),
        wanted,
        has,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_folders_as_dovecot_does() {
        for (name, folder) in [
            ("Work", ".Work"),
            ("Work/Invoices", ".Work.Invoices"),
            ("St. Kilda", ".St_ Kilda"),
            ("Q&A", ".Q&-A"),
            // From RFC 3501.
            ("台北/日本語", ".&U,BTFw-.&ZeVnLIqe-"),
            ("Café", ".Caf&AOk-"),
            ("🎉", ".&2DzfiQ-"),
        ] {
            assert_eq!(folder_name(name), folder);
        }
        let long = folder_name(&"é".repeat(200));
        assert!(long.len() <= 240, "{long}");
    }
}
