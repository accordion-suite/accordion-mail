//! Messages being written, and sending them.
//!
//! A draft is a message like any other, in Drafts, so it shows in lists,
//! in its conversation, and in the Maildir. What the person wrote is kept
//! beside it ([`Draft`]), with its files, since a message can't be changed
//! once it's stored: each save stores a new one in its place. That one
//! holds the text without the files, so saving as someone types doesn't
//! write a large attachment again and again.
//!
//! Sending happens in one transaction: the whole message goes to Sent, the
//! draft goes, and everyone it's for goes in the queue ([`crate::queue`]).
//! So a crash leaves a draft or a sent message, never both or neither.

use std::collections::BTreeSet;

use accordion_core::db::Migration;
use accordion_core::db::rusqlite::{self, OptionalExtension, Row, Transaction};
use accordion_core::sql_now;
use accordion_core::storage::{ContentHash, release_for};
use accordion_types::{MessageId, ThreadId, UserId};
use serde::{Deserialize, Serialize};

use crate::compose::Letter;
use crate::linked::{self, LinkedId};
use crate::message::{Attachment, MAX_PREVIEW, Person, READER, Read, one_line};
use crate::store::{
    Error, Flag, Insert, Role, Store, arrange, ensure_account, erase, hash_from, insert,
    next_modseq, role_id, set_flag, touch,
};
use crate::{OWNER, threads};

pub(crate) const MIGRATION: Migration = Migration {
    version: 5,
    name: "Write, send, and deliver messages",
    sql: "
        -- Every name the server has had in an address, such as
        -- home.example.com.
        CREATE TABLE mail_hosts (
            name TEXT PRIMARY KEY,
            since TEXT NOT NULL
        ) STRICT, WITHOUT ROWID;

        -- Messages being written here, beside what Drafts shows of them.
        CREATE TABLE mail_drafts (
            message_id BLOB PRIMARY KEY
                REFERENCES mail_messages (id) ON DELETE CASCADE,
            version INTEGER NOT NULL,
            -- What its text is stored under.
            key TEXT NOT NULL,
            -- What the person wrote, and who they were, as JSON.
            source TEXT NOT NULL,
            sender TEXT NOT NULL,
            -- The number its newest file got.
            last_file INTEGER NOT NULL DEFAULT 0
        ) STRICT, WITHOUT ROWID;
        CREATE TABLE mail_draft_files (
            message_id BLOB NOT NULL REFERENCES mail_drafts (message_id) ON DELETE CASCADE,
            number INTEGER NOT NULL,
            key TEXT NOT NULL,
            name TEXT NOT NULL,
            content_type TEXT NOT NULL,
            blob BLOB NOT NULL CHECK (length(blob) = 32),
            size INTEGER NOT NULL,
            -- Whether it's a picture in the text.
            inline INTEGER NOT NULL CHECK (inline IN (0, 1)),
            PRIMARY KEY (message_id, number)
        ) STRICT, WITHOUT ROWID;

        -- Sent messages that someone still has to get, with a row for each
        -- person. It goes in the transaction that gives it to them.
        CREATE TABLE mail_deliveries (
            id BLOB PRIMARY KEY CHECK (length(id) = 16),
            -- The sender's message. Deleting it for good stops the rest.
            message_id BLOB NOT NULL REFERENCES mail_messages (id) ON DELETE CASCADE,
            recipient BLOB NOT NULL CHECK (length(recipient) = 16),
            name TEXT,
            address TEXT NOT NULL,
            queued_at TEXT NOT NULL,
            next_at TEXT NOT NULL,
            tries INTEGER NOT NULL DEFAULT 0,
            -- Why the last try failed: full or problem.
            why TEXT
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_deliveries_next ON mail_deliveries (next_at);
        CREATE INDEX mail_deliveries_message ON mail_deliveries (message_id);
    ",
};

/// The most one message's files take together. Sent, they take a third
/// more, and [`crate::message::MAX_MESSAGE`] has to hold the text too.
pub(crate) const MAX_FILES_SIZE: u64 = 40 * 1024 * 1024;

/// The most files in one message.
const MAX_FILES: i64 = 100;

/// The most people one message goes to.
pub(crate) const MAX_PEOPLE: usize = 200;

/// The most people outside that are suggested from.
const MAX_KNOWN: i64 = 1000;

/// The longest text of a message, as a page.
const MAX_HTML: usize = 4 * 1024 * 1024;

/// What someone wrote so far.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Draft {
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    pub bcc: Vec<Person>,
    pub subject: String,
    /// The text as a page, as the web app's editor writes it.
    pub html: String,
    /// The same text on its own.
    pub text: String,
    pub answers: Option<Answers>,
    /// The address it goes from, if it isn't the person's own here: one of
    /// their accounts elsewhere, or another address of theirs here, such as
    /// an alias.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Whether the signature for its address goes under the text when
    /// it's sent.
    pub sign: bool,
}

/// The message a draft answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answers {
    pub message: MessageId,
    pub how: How,
    /// The line over the quoted message that says whose it is, in the
    /// writer's language.
    pub intro: String,
    /// Whether it's quoted under the text.
    pub quote: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum How {
    Reply,
    Forward,
}

/// A file in a draft.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftFile {
    /// Its number in the draft, which no other file of it ever has.
    pub number: u32,
    pub name: String,
    pub content_type: String,
    pub size: u64,
    /// Whether it's a picture in the text.
    pub inline: bool,
    pub hash: ContentHash,
}

impl DraftFile {
    /// The ID the text shows the picture by.
    pub fn content_id(&self, draft: MessageId) -> String {
        format!("f{}.{}@accordion", self.number, draft.as_uuid().simple())
    }
}

/// A draft, as it was last saved.
#[derive(Clone, Debug)]
pub struct Saved {
    pub id: MessageId,
    pub thread: ThreadId,
    /// Goes up with each save, for telling when another window saved it
    /// since.
    pub version: i64,
    pub draft: Draft,
    pub files: Vec<DraftFile>,
    /// Why it wasn't sent when it was due, until it's changed.
    pub problem: Option<String>,
}

/// A file to add to a draft.
pub struct NewFile {
    pub name: String,
    pub content_type: String,
    pub inline: bool,
    pub contents: Vec<u8>,
}

/// A message that's ready to send.
pub(crate) struct Outgoing {
    /// The draft it was made from, or `None` for a message a mail app sent.
    pub draft: Option<MessageId>,
    /// The draft's version that it was made from.
    pub version: i64,
    /// Its ID in the sender's mail.
    pub id: MessageId,
    pub contents: Vec<u8>,
    /// What the reader found in it, or `None` to read it later.
    pub read: Option<Read>,
    /// Everyone on this server it goes to, apart from the sender.
    pub to: Vec<(UserId, Person)>,
    /// Whether the sender is among them.
    pub to_self: bool,
    /// The address it's from.
    pub from: String,
    /// Everyone on other servers it goes to, each with their domain as DNS
    /// has it.
    pub outside: Vec<(Person, String)>,
    /// The account elsewhere it goes through, and its Message-ID.
    pub via: Option<(LinkedId, String)>,
    /// Whether it waited to be sent ([`crate::later`]), rather than going
    /// as soon as it was.
    pub due: bool,
}

impl Draft {
    /// Checks and tidies what a browser sent.
    pub(crate) fn checked(mut self) -> Result<Self, Error> {
        if self.to.len() + self.cc.len() + self.bcc.len() > MAX_PEOPLE {
            return Err(Error::TooManyPeople);
        }
        if self.html.len() > MAX_HTML || self.text.len() > MAX_HTML {
            return Err(Error::TooLarge);
        }
        self.subject = one_line(&self.subject).chars().take(MAX_LINE).collect();
        for person in self.to.iter_mut().chain(&mut self.cc).chain(&mut self.bcc) {
            person.address = one_line(&person.address).chars().take(MAX_LINE).collect();
            person.name = person
                .name
                .take()
                .map(|name| one_line(&name).chars().take(MAX_LINE).collect())
                .filter(|name: &String| !name.is_empty());
        }
        if let Some(answers) = &mut self.answers {
            answers.intro = answers.intro.chars().take(MAX_INTRO).collect();
        }
        self.from = self
            .from
            .take()
            .map(|from| {
                one_line(&from)
                    .to_lowercase()
                    .chars()
                    .take(MAX_LINE)
                    .collect()
            })
            .filter(|from: &String| !from.is_empty());
        Ok(self)
    }

    /// What lists and conversations show of it, as the reader finds in
    /// messages that arrive.
    fn details(&self, from: &Person, draft: MessageId, files: &[DraftFile]) -> Read {
        Read {
            subject: self.subject.clone(),
            thread_subject: self.subject.clone(),
            from: vec![from.clone()],
            to: self.to.clone(),
            cc: self.cc.clone(),
            bcc: self.bcc.clone(),
            preview: one_line(&self.text).chars().take(MAX_PREVIEW).collect(),
            attachments: files
                .iter()
                .map(|file| Attachment {
                    part: file.number,
                    name: Some(file.name.clone()),
                    content_type: file.content_type.clone(),
                    size: file.size,
                    content_id: Some(file.content_id(draft)),
                    shown: file.inline,
                })
                .collect(),
            ..Read::default()
        }
        .shortened()
    }

    /// The message that Drafts and the Maildir hold.
    fn message(&self, from: &Person, draft: MessageId) -> Vec<u8> {
        Letter {
            id: format!("{}@accordion", draft.as_uuid()),
            from: from.clone(),
            to: self.to.clone(),
            cc: self.cc.clone(),
            bcc: self.bcc.clone(),
            subject: self.subject.clone(),
            html: self.html.clone(),
            text: self.text.clone(),
            ..Letter::default()
        }
        .write()
    }
}

/// The longest subject, name, or address kept, in characters.
const MAX_LINE: usize = 1000;
/// The longest line over a quoted message, which for a forwarded one is
/// several.
const MAX_INTRO: usize = 20_000;

/// What one save of a draft's message is stored under. Each has its own,
/// since a stored message never changes.
fn new_key(id: MessageId) -> String {
    format!("{id}/{}", MessageId::generate())
}

impl Store {
    /// Keeps a new draft, in the conversation it answers if it does.
    pub(crate) async fn new_draft(
        &self,
        owner: UserId,
        from: Person,
        draft: Draft,
    ) -> Result<Saved, Error> {
        self.new_draft_in(owner, from, draft, None).await
    }

    /// Keeps a new draft in `thread`, or without one, in the conversation
    /// it answers if it does.
    pub(crate) async fn new_draft_in(
        &self,
        owner: UserId,
        from: Person,
        draft: Draft,
        thread: Option<ThreadId>,
    ) -> Result<Saved, Error> {
        let draft = draft.checked()?;
        let id = MessageId::generate();
        let message = draft.message(&from, id);
        let key = new_key(id);
        let stored = key.clone();
        let saved = self
            .storage
            .store_for(owner, OWNER, &key, &message[..], move |tx, blob| {
                ensure_account(tx, owner)?;
                let thread = match (thread, &draft.answers) {
                    (Some(thread), _) => Some(thread),
                    (None, Some(answers)) => thread_of(tx, owner, answers.message)?,
                    (None, None) => None,
                }
                .unwrap_or_else(ThreadId::generate);
                let insertion = Insert {
                    id,
                    thread,
                    blob,
                    received: None,
                };
                insert(tx, owner, insertion)?;
                set_flag(tx, id, Flag::Draft, true)?;
                set_flag(tx, id, Flag::Seen, true)?;
                let drafts = BTreeSet::from([role_id(tx, owner, Role::Drafts)?]);
                arrange(tx, owner, id, &drafts, &BTreeSet::new())?;
                tx.execute(
                    "INSERT INTO mail_drafts (message_id, version, key, source, sender)
                         VALUES (?1, 1, ?2, ?3, ?4)",
                    (id.as_uuid(), stored, json(&draft), json(&from)),
                )?;
                show(tx, id)?;
                Ok::<_, Error>(Saved {
                    id,
                    thread,
                    version: 1,
                    draft,
                    files: Vec::new(),
                    problem: None,
                })
            })
            .await?;
        self.tell(owner);
        Ok(saved)
    }

    /// Saves a draft again, and returns its new version. `version` is the
    /// one it was changed from: if another window saved it since, it's
    /// left alone.
    pub(crate) async fn save_draft(
        &self,
        owner: UserId,
        from: Person,
        id: MessageId,
        version: i64,
        draft: Draft,
    ) -> Result<i64, Error> {
        let draft = draft.checked()?;
        let next = version + 1;
        let message = draft.message(&from, id);
        let key = new_key(id);
        let stored = key.clone();
        self.storage
            .store_for(owner, OWNER, &key, &message[..], move |tx, blob| {
                check(tx, owner, id, Some(version))?;
                crate::later::not_waiting(tx, id)?;
                release_text(tx, id)?;
                let modseq = next_modseq(tx, owner)?;
                touch(tx, owner, id, modseq)?;
                tx.execute(
                    concat!(
                        "UPDATE mail_messages SET blob = ?2, size = ?3, received_at = ",
                        sql_now!(),
                        " WHERE id = ?1"
                    ),
                    (
                        id.as_uuid(),
                        &blob.hash.0[..],
                        i64::try_from(blob.size).unwrap_or(i64::MAX),
                    ),
                )?;
                // To mail apps, it's a new message each time.
                let mailboxes: Vec<accordion_types::MailboxId> = tx
                    .prepare_cached("SELECT mailbox_id FROM mail_placements WHERE message_id = ?1")?
                    .query_map([id.as_uuid()], |row| {
                        Ok(accordion_types::MailboxId::from_uuid(row.get(0)?))
                    })?
                    .collect::<Result<_, _>>()?;
                for mailbox in mailboxes {
                    let uid: i64 = tx
                        .prepare_cached(
                            "UPDATE mail_mailboxes SET uid_next = uid_next + 1 WHERE id = ?1
                                 RETURNING uid_next - 1",
                        )?
                        .query_row([mailbox.as_uuid()], |row| row.get(0))?;
                    tx.prepare_cached(
                        "UPDATE mail_placements SET uid = ?3, received_at =
                                 (SELECT received_at FROM mail_messages WHERE id = ?2)
                             WHERE mailbox_id = ?1 AND message_id = ?2",
                    )?
                    .execute((mailbox.as_uuid(), id.as_uuid(), uid))?;
                }
                tx.execute(
                    "UPDATE mail_drafts SET version = ?2, key = ?3, source = ?4, sender = ?5,
                         problem = NULL
                     WHERE message_id = ?1",
                    (id.as_uuid(), next, stored, json(&draft), json(&from)),
                )?;
                show(tx, id)?;
                Ok::<_, Error>(())
            })
            .await?;
        self.tell(owner);
        Ok(next)
    }

    /// One of `owner`'s drafts, to go on writing.
    pub(crate) async fn draft(&self, owner: UserId, id: MessageId) -> Result<Saved, Error> {
        self.db
            .read(move |conn| {
                check(conn, owner, id, None)?;
                let (thread, version, source, problem): (ThreadId, i64, String, Option<String>) =
                    conn.query_row(
                        "SELECT m.thread_id, d.version, d.source, d.problem FROM mail_drafts d
                         JOIN mail_messages m ON m.id = d.message_id WHERE d.message_id = ?1",
                        [id.as_uuid()],
                        |row| {
                            Ok((
                                ThreadId::from_uuid(row.get(0)?),
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                            ))
                        },
                    )?;
                Ok(Saved {
                    id,
                    thread,
                    version,
                    draft: serde_json::from_str(&source).unwrap_or_default(),
                    files: files(conn, id)?,
                    problem,
                })
            })
            .await
    }

    /// A file in one of `owner`'s drafts, wherever the draft is, or `None`
    /// if the message isn't a draft of Mail's own.
    pub(crate) async fn draft_file(
        &self,
        owner: UserId,
        id: MessageId,
        number: u32,
    ) -> Result<Option<DraftFile>, Error> {
        self.db
            .read(move |conn| {
                let is_draft: bool = conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM mail_drafts d
                                    JOIN mail_messages m ON m.id = d.message_id
                                    WHERE d.message_id = ?1 AND m.owner_id = ?2)",
                    (id.as_uuid(), owner.as_uuid()),
                    |row| row.get(0),
                )?;
                if !is_draft {
                    return Ok(None);
                }
                files(conn, id)?
                    .into_iter()
                    .find(|file| file.number == number)
                    .map(Some)
                    .ok_or(Error::NotFound)
            })
            .await
    }

    /// Adds a file to a draft.
    pub(crate) async fn add_draft_file(
        &self,
        owner: UserId,
        id: MessageId,
        file: NewFile,
    ) -> Result<DraftFile, Error> {
        if file.contents.len() as u64 > MAX_FILES_SIZE {
            return Err(Error::FilesTooLarge);
        }
        // Before storing it, which takes a while for a large one.
        self.db
            .read(move |conn| {
                check(conn, owner, id, None)?;
                crate::later::not_waiting(conn, id)
            })
            .await?;
        let key = new_key(id);
        let stored = key.clone();
        let contents = file.contents;
        let (name, content_type, inline) = (file.name, file.content_type, file.inline);
        let added = self
            .storage
            .store_for(owner, OWNER, &key, &contents[..], move |tx, blob| {
                check(tx, owner, id, None)?;
                crate::later::not_waiting(tx, id)?;
                let (count, taken): (i64, i64) = tx.query_row(
                    "SELECT count(*), coalesce(sum(size), 0) FROM mail_draft_files
                     WHERE message_id = ?1",
                    [id.as_uuid()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                if count >= MAX_FILES || taken.unsigned_abs() + blob.size > MAX_FILES_SIZE {
                    return Err(Error::FilesTooLarge);
                }
                let number: u32 = tx.query_row(
                    "UPDATE mail_drafts SET last_file = last_file + 1 WHERE message_id = ?1
                     RETURNING last_file",
                    [id.as_uuid()],
                    |row| row.get(0),
                )?;
                tx.execute(
                    "INSERT INTO mail_draft_files
                         (message_id, number, key, name, content_type, blob, size, inline)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        id.as_uuid(),
                        number,
                        stored,
                        name,
                        content_type,
                        &blob.hash.0[..],
                        i64::try_from(blob.size).unwrap_or(i64::MAX),
                        inline,
                    ],
                )?;
                show(tx, id)?;
                Ok(DraftFile {
                    number,
                    name,
                    content_type,
                    size: blob.size,
                    inline,
                    hash: blob.hash,
                })
            })
            .await?;
        self.tell(owner);
        Ok(added)
    }

    /// Takes a file out of a draft.
    pub(crate) async fn remove_draft_file(
        &self,
        owner: UserId,
        id: MessageId,
        number: u32,
    ) -> Result<(), Error> {
        self.db
            .write(move |tx| {
                check(tx, owner, id, None)?;
                crate::later::not_waiting(tx, id)?;
                let key: String = tx
                    .query_row(
                        "DELETE FROM mail_draft_files WHERE message_id = ?1 AND number = ?2
                         RETURNING key",
                        (id.as_uuid(), number),
                        |row| row.get(0),
                    )
                    .optional()?
                    .ok_or(Error::NotFound)?;
                release_for(tx, OWNER, &key)?;
                show(tx, id)
            })
            .await?;
        self.tell(owner);
        Ok(())
    }

    /// Deletes a draft for good, such as one whose text was all taken out
    /// again.
    pub(crate) async fn drop_draft(&self, owner: UserId, id: MessageId) -> Result<(), Error> {
        self.db
            .write(move |tx| {
                check(tx, owner, id, None)?;
                let modseq = next_modseq(tx, owner)?;
                touch(tx, owner, id, modseq)?;
                erase(tx, id)
            })
            .await?;
        self.tell(owner);
        Ok(())
    }

    /// Deletes a draft a mail app saved, once Mail has made one of its own
    /// from it. Mail's own drafts are left alone.
    pub(crate) async fn drop_app_draft(&self, owner: UserId, id: MessageId) -> Result<(), Error> {
        self.db
            .write(move |tx| {
                let ours: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM mail_drafts WHERE message_id = ?1)",
                    [id.as_uuid()],
                    |row| row.get(0),
                )?;
                if ours {
                    return Err(Error::NoDraft);
                }
                let modseq = next_modseq(tx, owner)?;
                touch(tx, owner, id, modseq)?;
                erase(tx, id)
            })
            .await?;
        self.tell(owner);
        Ok(())
    }

    /// Sends a message: it goes to Sent, its draft goes, and everyone it's
    /// for goes in the queue, all or nothing. Returns its conversation.
    pub(crate) async fn send(&self, owner: UserId, out: Outgoing) -> Result<ThreadId, Error> {
        let Outgoing {
            draft,
            version,
            id,
            contents,
            read,
            to,
            to_self,
            from,
            outside,
            via,
            due,
        } = out;
        let thread = self
            .storage
            .store_for(
                owner,
                OWNER,
                &id.to_string(),
                &contents[..],
                move |tx, blob| {
                    if blob.size > crate::message::MAX_MESSAGE {
                        return Err(Error::TooLarge);
                    }
                    // A mail app's message has no draft. It finds its
                    // conversation by what it answers, as mail coming in
                    // does.
                    let source = match draft {
                        Some(draft) => {
                            check(tx, owner, draft, Some(version))?;
                            crate::later::check_due(tx, draft, due)?;
                            let source: String = tx.query_row(
                                "SELECT source FROM mail_drafts WHERE message_id = ?1",
                                [draft.as_uuid()],
                                |row| row.get(0),
                            )?;
                            serde_json::from_str(&source).unwrap_or_default()
                        }
                        None => Draft::default(),
                    };
                    // A new message takes its draft's conversation, which
                    // waiting showed. An answer finds its own by what it
                    // answers and its subject.
                    let thread = match (draft, &source.answers) {
                        (Some(draft), None) => thread_of(tx, owner, draft)?,
                        _ => None,
                    };
                    let insertion = Insert {
                        id,
                        thread: thread.unwrap_or_else(ThreadId::generate),
                        blob,
                        received: None,
                    };
                    let modseq = insert(tx, owner, insertion)?;
                    set_flag(tx, id, Flag::Seen, !to_self)?;
                    let mut mailboxes = BTreeSet::from([role_id(tx, owner, Role::Sent)?]);
                    if to_self {
                        mailboxes.insert(role_id(tx, owner, Role::Inbox)?);
                    }
                    arrange(tx, owner, id, &mailboxes, &BTreeSet::new())?;
                    if let Some(read) = &read {
                        keep_details(tx, id, read)?;
                        threads::join(tx, owner, id, read, modseq)?;
                        crate::snooze::joined(tx, owner, id)?;
                    }
                    // What comes to their own Inbox goes through their
                    // rules, as anyone's does, but doesn't ring.
                    if to_self {
                        crate::rules::arrived(tx, owner, id, false)?;
                    }
                    if let Some(answers) = source.answers
                        && thread_of(tx, owner, answers.message)?.is_some()
                    {
                        touch(tx, owner, answers.message, modseq)?;
                        let flag = match answers.how {
                            How::Reply => Flag::Answered,
                            How::Forward => Flag::Forwarded,
                        };
                        set_flag(tx, answers.message, flag, true)?;
                    }
                    for (person, address) in &to {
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
                                person.as_uuid(),
                                &address.name,
                                &address.address,
                            ),
                        )?;
                    }
                    if let Some((_, message_id)) = &via {
                        linked::note_sent(tx, owner, &from, message_id)?;
                    }
                    for (person, domain) in &outside {
                        tx.execute(
                            concat!(
                                "INSERT INTO mail_outside
                                     (id, message_id, sender, name, address, domain, queued_at,
                                      next_at, linked_id)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ",
                                sql_now!(),
                                ", ",
                                sql_now!(),
                                ", ?7)"
                            ),
                            (
                                MessageId::generate().as_uuid(),
                                id.as_uuid(),
                                &from,
                                &person.name,
                                &person.address,
                                domain,
                                via.as_ref().map(|(linked, _)| *linked.as_uuid()),
                            ),
                        )?;
                        tx.execute(
                            concat!(
                                "INSERT INTO mail_known (owner_id, address, name, last_at)
                                 VALUES (?1, ?2, ?3, ",
                                sql_now!(),
                                ") ON CONFLICT (owner_id, address) DO UPDATE
                                 SET name = coalesce(excluded.name, name),
                                     last_at = excluded.last_at"
                            ),
                            (owner.as_uuid(), person.address.to_lowercase(), &person.name),
                        )?;
                    }
                    if let Some(draft) = draft {
                        touch(tx, owner, draft, modseq)?;
                        erase(tx, draft)?;
                    }
                    Ok(thread_of(tx, owner, id)?.expect("it was just kept"))
                },
            )
            .await?;
        self.outgoing.notify_one();
        self.leaving.notify_one();
        self.unread.notify_one();
        self.ruled.notify_one();
        self.tell(owner);
        Ok(thread)
    }

    /// People on other servers that `owner` has written to, the latest
    /// first.
    pub(crate) async fn known(&self, owner: UserId) -> Result<Vec<Person>, Error> {
        self.db
            .read(move |conn| {
                conn.prepare_cached(
                    "SELECT name, address FROM mail_known WHERE owner_id = ?1
                     ORDER BY last_at DESC LIMIT ?2",
                )?
                .query_map((owner.as_uuid(), MAX_KNOWN), |row| {
                    Ok(Person {
                        name: row.get(0)?,
                        address: row.get(1)?,
                    })
                })?
                .collect::<Result<_, _>>()
                .map_err(Error::from)
            })
            .await
    }
}

fn json(value: &impl Serialize) -> String {
    serde_json::to_string(value).expect("drafts are JSON")
}

/// Keeps what a message says, as though the reader had just read it.
pub(crate) fn keep_details(
    tx: &Transaction<'_>,
    id: MessageId,
    read: &Read,
) -> rusqlite::Result<()> {
    let files = read.attachments.iter().any(|file| !file.shown);
    tx.execute(
        "UPDATE mail_messages SET details = ?2, reader = ?3, files = ?4 WHERE id = ?1",
        (id.as_uuid(), json(read), READER, files),
    )?;
    Ok(())
}

/// The conversation one of `owner`'s messages is in, or `None` if it's
/// gone.
fn thread_of(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
) -> rusqlite::Result<Option<ThreadId>> {
    tx.query_row(
        "SELECT thread_id FROM mail_messages WHERE id = ?1 AND owner_id = ?2",
        (id.as_uuid(), owner.as_uuid()),
        |row| Ok(ThreadId::from_uuid(row.get(0)?)),
    )
    .optional()
}

/// Whether `owner` can go on writing a draft: it's theirs, it isn't in
/// Trash, and with `version`, nobody saved it since.
pub(crate) fn check(
    conn: &rusqlite::Connection,
    owner: UserId,
    id: MessageId,
    version: Option<i64>,
) -> Result<(), Error> {
    let (now, removed): (i64, bool) = conn
        .query_row(
            "SELECT d.version, m.removed_at IS NOT NULL FROM mail_drafts d
             JOIN mail_messages m ON m.id = d.message_id
             WHERE d.message_id = ?1 AND m.owner_id = ?2",
            (id.as_uuid(), owner.as_uuid()),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(Error::NoDraft)?;
    if removed {
        return Err(Error::DraftInTrash);
    }
    match version {
        Some(version) if version != now => Err(Error::DraftChanged),
        _ => Ok(()),
    }
}

fn files(conn: &rusqlite::Connection, id: MessageId) -> Result<Vec<DraftFile>, Error> {
    let file = |row: &Row<'_>| {
        Ok(DraftFile {
            number: row.get(0)?,
            name: row.get(1)?,
            content_type: row.get(2)?,
            size: row.get::<_, i64>(3)?.unsigned_abs(),
            inline: row.get(4)?,
            hash: hash_from(row, 5)?,
        })
    };
    Ok(conn
        .prepare_cached(
            "SELECT number, name, content_type, size, inline, blob FROM mail_draft_files
             WHERE message_id = ?1 ORDER BY number",
        )?
        .query_map([id.as_uuid()], file)?
        .collect::<Result<_, _>>()?)
}

/// Brings what lists show of a draft up to date with it and its files.
fn show(tx: &Transaction<'_>, id: MessageId) -> Result<(), Error> {
    let (source, sender): (String, String) = tx.query_row(
        "SELECT source, sender FROM mail_drafts WHERE message_id = ?1",
        [id.as_uuid()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let draft: Draft = serde_json::from_str(&source).unwrap_or_default();
    let sender: Person = serde_json::from_str(&sender).unwrap_or_default();
    let details = draft.details(&sender, id, &files(tx, id)?);
    keep_details(tx, id, &details)?;
    Ok(())
}

/// Lets go of a draft's text. Returns whether the message is a draft.
fn release_text(tx: &Transaction<'_>, id: MessageId) -> Result<bool, Error> {
    let key: Option<String> = tx
        .query_row(
            "SELECT key FROM mail_drafts WHERE message_id = ?1",
            [id.as_uuid()],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(key) = &key {
        release_for(tx, OWNER, key)?;
    }
    Ok(key.is_some())
}

/// Lets go of what a message stored: the message, or a draft's text and
/// files.
pub(crate) fn release_all(tx: &Transaction<'_>, id: MessageId) -> Result<(), Error> {
    if !release_text(tx, id)? {
        release_for(tx, OWNER, &id.to_string())?;
        return Ok(());
    }
    let keys: Vec<String> = tx
        .prepare_cached("SELECT key FROM mail_draft_files WHERE message_id = ?1")?
        .query_map([id.as_uuid()], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    for key in keys {
        release_for(tx, OWNER, &key)?;
    }
    Ok(())
}
