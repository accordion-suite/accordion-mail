//! Messages, mailboxes, labels, and flags.
//!
//! A mailbox is a place a message can be, and a message can be in several,
//! as with Gmail's labels. Everyone has [`Role`]'s six, and makes labels
//! of their own. These always hold:
//!
//! - A message is in at least one mailbox. Taking it out of its last one
//!   puts it in Archive, so nothing disappears without being deleted.
//! - Spam and Trash are exclusive. A message that goes there leaves the
//!   rest, and comes back to them if it's taken out again.
//! - Inbox and Archive are exclusive of each other.
//! - A message and its contents are kept, and let go of, in one
//!   transaction.
//!
//! Each change is noted for the Maildir in the same transaction, and
//! [`crate::maildir`] carries it out on disk.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use accordion_core::db::rusqlite::{self, OptionalExtension, Row, Transaction};
use accordion_core::db::{self, Database, Migration};
use accordion_core::live::{Hint, Live};
use accordion_core::sql_now;
use accordion_core::storage::{self, Blob, ContentHash, Storage};
use accordion_module::Services;
use accordion_types::{MailboxId, MessageId, ThreadId, UserId};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{Notify, broadcast};

use crate::maildir::{self, folder_name};
use crate::message::{MAX_MESSAGE, READER, Read};
use crate::{MIGRATIONS, OWNER, drafts, linked, threads, words};

/// The longest label, in characters, with the labels it's nested in.
const MAX_LABEL: usize = 200;

/// The most labels one person can have.
const MAX_LABELS: i64 = 1000;

/// How many times a message is tried before it's shown as one that can't
/// be read.
pub const READ_TRIES: u32 = 3;

/// The kind of live hint a change to someone's mail sends them.
const HINT: &str = "mail";

/// The most messages one step of background work takes at once.
pub(crate) const BATCH: usize = 200;

pub(crate) const MIGRATION: Migration = Migration {
    version: 1,
    name: "Create accounts, mailboxes, and messages",
    sql: "
        -- Everyone who has mail.
        CREATE TABLE mail_accounts (
            owner_id BLOB PRIMARY KEY CHECK (length(owner_id) = 16),
            -- Goes up with every change, for telling what changed since.
            modseq INTEGER NOT NULL DEFAULT 0,
            -- The last uid_validity given to one of their mailboxes.
            uid_validity INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        ) STRICT, WITHOUT ROWID;

        CREATE TABLE mail_mailboxes (
            id BLOB PRIMARY KEY CHECK (length(id) = 16),
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            -- NULL for a label.
            -- [`crate::snooze`] lets it be 'snoozed' too.
            role TEXT CHECK (role IN ('inbox', 'drafts', 'sent', 'archive', 'spam', 'trash')),
            -- A label nested in another has both names, such as
            -- Work/Invoices.
            name TEXT NOT NULL,
            -- The name in lowercase, since names that differ only in case
            -- would confuse mail apps.
            name_key TEXT NOT NULL,
            -- Its folder in the Maildir, such as .Work.Invoices. Inbox is
            -- the Maildir itself, with an empty name.
            folder TEXT NOT NULL,
            -- The numbers IMAP knows messages by. They're never used again
            -- in the same mailbox.
            uid_validity INTEGER NOT NULL,
            uid_next INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            UNIQUE (owner_id, name_key),
            UNIQUE (owner_id, folder)
        ) STRICT, WITHOUT ROWID;
        CREATE UNIQUE INDEX mail_mailboxes_role ON mail_mailboxes (owner_id, role)
            WHERE role IS NOT NULL;

        CREATE TABLE mail_messages (
            id BLOB PRIMARY KEY CHECK (length(id) = 16),
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            thread_id BLOB NOT NULL CHECK (length(thread_id) = 16),
            -- The message itself, in core's storage.
            blob BLOB NOT NULL CHECK (length(blob) = 32),
            size INTEGER NOT NULL,
            received_at TEXT NOT NULL,
            modseq INTEGER NOT NULL,
            seen INTEGER NOT NULL DEFAULT 0 CHECK (seen IN (0, 1)),
            starred INTEGER NOT NULL DEFAULT 0 CHECK (starred IN (0, 1)),
            answered INTEGER NOT NULL DEFAULT 0 CHECK (answered IN (0, 1)),
            forwarded INTEGER NOT NULL DEFAULT 0 CHECK (forwarded IN (0, 1)),
            draft INTEGER NOT NULL DEFAULT 0 CHECK (draft IN (0, 1)),
            -- While it's in Spam or Trash: since when, and the mailboxes it
            -- goes back to, as a JSON list.
            removed_at TEXT,
            came_from TEXT,
            -- What the reader found: NULL until it has read it.
            details TEXT,
            -- The reader's version that read it, or gave up on it.
            reader INTEGER,
            tries INTEGER NOT NULL DEFAULT 0
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_messages_thread ON mail_messages (owner_id, thread_id);
        CREATE INDEX mail_messages_unread ON mail_messages (id) WHERE reader IS NULL;
        CREATE INDEX mail_messages_removed ON mail_messages (removed_at)
            WHERE removed_at IS NOT NULL;

        -- Which mailboxes each message is in.
        CREATE TABLE mail_placements (
            mailbox_id BLOB NOT NULL REFERENCES mail_mailboxes (id) ON DELETE CASCADE,
            message_id BLOB NOT NULL REFERENCES mail_messages (id) ON DELETE CASCADE,
            uid INTEGER NOT NULL,
            -- The message's, so a mailbox lists quickly.
            received_at TEXT NOT NULL,
            PRIMARY KEY (mailbox_id, message_id),
            UNIQUE (mailbox_id, uid)
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_placements_message ON mail_placements (message_id);
        CREATE INDEX mail_placements_newest
            ON mail_placements (mailbox_id, received_at, message_id);
    ",
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("That message doesn't exist. It may have been deleted.")]
    NotFound,

    #[error("That label doesn't exist. It may have been deleted.")]
    NoMailbox,

    #[error(
        "Labels can be up to {MAX_LABEL} characters long. A slash puts one label inside \
         another, such as Work/Invoices."
    )]
    LabelName,

    #[error("There's already a label with that name. Choose a different name.")]
    LabelTaken,

    #[error("You can have up to {MAX_LABELS} labels. Delete some, then try again.")]
    TooManyLabels,

    #[error("Inbox, Drafts, Sent, Archive, Spam, and Trash can't be renamed or deleted.")]
    NotALabel,

    #[error(
        "An account's Inbox can't be renamed or deleted. Remove the account in Settings instead."
    )]
    AccountInbox,

    #[error("Only messages in Trash or Spam can be deleted for good.")]
    NotInTrash,

    #[error("Messages can be up to 64 MB, with their attachments.")]
    TooLarge,

    #[error("That draft doesn't exist. It may have been sent or deleted.")]
    NoDraft,

    #[error("This draft is in Trash. Restore it to go on writing.")]
    DraftInTrash,

    #[error("This draft was changed in another window.")]
    DraftChanged,

    #[error("This message is waiting to be sent. Cancel sending it first.")]
    Waiting,

    /// A waiting message that isn't due, or isn't waiting any more.
    #[error("This message isn't due to be sent.")]
    NotDue,

    /// A time to send a message at, or to snooze one until, that's past
    /// or more than a year away.
    #[error("Choose a time in the next year.")]
    SendAt,

    #[error("Attachments can take up to 40 MB in all. Share larger files from Drive instead.")]
    FilesTooLarge,

    #[error("A message can go to up to 200 people.")]
    TooManyPeople,

    #[error("That domain is already here.")]
    DomainTaken,

    #[error("That domain isn't here. It may have been removed.")]
    NoDomain,

    #[error("More than one person would have the address \"{0}\". Give each person their own.")]
    AddressTaken(String),

    #[error("\"{0}\" is kept for mail about the server. Choose a different address.")]
    AddressReserved(String),

    #[error(
        "Addresses can have lowercase letters, numbers, hyphens, and underscores, with single \
         periods between them."
    )]
    AddressName,

    #[error("{0} is already taken. Choose a different address.")]
    AliasTaken(String),

    #[error(
        "You can have up to {} aliases. Remove one, then try again.",
        crate::aliases::MAX_ALIASES
    )]
    TooManyAliases,

    #[error("That alias isn't here. It may have been removed.")]
    NoAlias,

    #[error("That rule isn't here. It may have been deleted.")]
    NoRule,

    #[error(
        "You can have up to {} rules. Delete some, then try again.",
        crate::rules::MAX_RULES
    )]
    TooManyRules,

    /// A rule, or a forwarding address, that can't be kept as it is.
    #[error("{0}")]
    Rule(String),

    #[error("Your rules changed in another window. Try again.")]
    RulesChanged,

    #[error("{0} hasn't confirmed forwarding yet. Enter the code that was sent there first.")]
    NotConfirmed(String),

    #[error("That code isn't right. Check the message sent to {0}, then try again.")]
    WrongCode(String),

    #[error("That code was tried too many times. Send a new one.")]
    TooManyTries,

    #[error(
        "You can forward to up to {} addresses. Remove one, then try again.",
        crate::rules::MAX_FORWARDS
    )]
    TooManyForwards,

    #[error("A code was sent to {0} a moment ago. Wait a minute, then try again.")]
    AskedRecently(String),

    #[error("That address isn't one you forward to. It may have been removed.")]
    NoForward,

    #[error(transparent)]
    Storage(#[from] storage::Error),

    #[error(transparent)]
    Database(#[from] db::Error),

    #[error(transparent)]
    Index(#[from] accordion_core::texts::Error),
}

impl From<rusqlite::Error> for Error {
    fn from(err: rusqlite::Error) -> Self {
        Self::Database(err.into())
    }
}

/// What a mailbox is for, apart from labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Inbox,
    /// Conversations put away until a time the person chose
    /// ([`crate::snooze`]).
    Snoozed,
    Drafts,
    Sent,
    Archive,
    Spam,
    Trash,
}

impl Role {
    pub const ALL: [Self; 7] = [
        Self::Inbox,
        Self::Snoozed,
        Self::Drafts,
        Self::Sent,
        Self::Archive,
        Self::Spam,
        Self::Trash,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Snoozed => "snoozed",
            Self::Drafts => "drafts",
            Self::Sent => "sent",
            Self::Archive => "archive",
            Self::Spam => "spam",
            Self::Trash => "trash",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.as_str() == text)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Inbox => "Inbox",
            Self::Snoozed => "Snoozed",
            Self::Drafts => "Drafts",
            Self::Sent => "Sent",
            Self::Archive => "Archive",
            Self::Spam => "Spam",
            Self::Trash => "Trash",
        }
    }

    /// Whether a message here is in no other mailbox.
    pub(crate) fn is_exclusive(self) -> bool {
        matches!(self, Self::Spam | Self::Trash)
    }
}

/// One of a person's mailboxes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mailbox {
    pub id: MailboxId,
    /// `None` for a label.
    pub role: Option<Role>,
    pub name: String,
    pub messages: u64,
    pub unseen: u64,
}

/// What can be said of a message by whoever has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Flag {
    Seen,
    Starred,
    Answered,
    Forwarded,
    Draft,
}

impl Flag {
    pub(crate) const ALL: [Self; 5] = [
        Self::Seen,
        Self::Starred,
        Self::Answered,
        Self::Forwarded,
        Self::Draft,
    ];

    fn column(self) -> &'static str {
        match self {
            Self::Seen => "seen",
            Self::Starred => "starred",
            Self::Answered => "answered",
            Self::Forwarded => "forwarded",
            Self::Draft => "draft",
        }
    }
}

/// How far reading a message has come.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reading {
    /// It arrived a moment ago.
    Waiting,
    Done(Box<Read>),
    /// It couldn't be read. It's still there, whole.
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: MessageId,
    pub thread: ThreadId,
    /// The message as it arrived, for [`Store::contents`].
    pub hash: ContentHash,
    pub size: u64,
    pub received_at: String,
    pub flags: BTreeSet<Flag>,
    pub mailboxes: BTreeSet<MailboxId>,
    pub reading: Reading,
}

/// Where a new message goes, and how.
#[derive(Clone, Debug, Default)]
pub struct New {
    /// Mailboxes of the person's. With none, it goes to their Inbox.
    pub mailboxes: BTreeSet<MailboxId>,
    pub flags: BTreeSet<Flag>,
    /// When it arrived, for one that comes from another mail service.
    /// `None` for now.
    pub received: Option<SystemTime>,
}

/// A message for the reader.
pub(crate) struct Waiting {
    pub id: MessageId,
    pub hash: ContentHash,
}

/// Everyone's mail. Cloning it is cheap.
#[derive(Clone)]
pub struct Store {
    pub(crate) db: Database,
    pub(crate) storage: Storage,
    live: Live,
    /// Rung when there may be messages to read.
    pub(crate) unread: Arc<Notify>,
    /// Rung when there may be messages to deliver.
    pub(crate) outgoing: Arc<Notify>,
    /// Rung when there may be messages for other servers.
    pub(crate) leaving: Arc<Notify>,
    /// Rung when the Maildir may be behind.
    pub(crate) changed: Arc<Notify>,
    /// The words in everyone's messages ([`crate::words`]).
    pub(crate) index: Database,
    /// Rung when the index may be behind.
    pub(crate) reworded: Arc<Notify>,
    /// Rung when an account elsewhere may be due a look ([`crate::linked`]).
    pub(crate) fetching: Arc<Notify>,
    /// Rung when a message waiting to be sent may be due sooner
    /// ([`crate::later`]).
    pub(crate) later: Arc<Notify>,
    /// Rung when a snoozed conversation may be due back sooner
    /// ([`crate::snooze`]).
    pub(crate) snoozes: Arc<Notify>,
    /// Rung when new messages may be ready for their rules
    /// ([`crate::rules`]).
    pub(crate) ruled: Arc<Notify>,
    /// Whose mail changed, for mail apps that wait to hear
    /// ([`crate::apps`]).
    pub(crate) changes: broadcast::Sender<UserId>,
}

impl Store {
    /// Opens the store, creating its tables first.
    pub async fn open(services: &Services) -> Result<Self, Error> {
        let db = services.db.clone();
        db.migrate(OWNER, MIGRATIONS).await?;
        // A better reader gets another try at everything, since it may find
        // something this one didn't. What was found before stays until then.
        db.write(|tx| {
            tx.execute(
                // Mail writes what a draft says by itself.
                "UPDATE mail_messages SET reader = NULL, tries = 0
                 WHERE reader < ?1 AND id NOT IN (SELECT message_id FROM mail_drafts)",
                [READER],
            )
        })
        .await
        .map_err(Error::from)?;
        Ok(Self {
            db,
            storage: services.storage.clone(),
            live: services.live.clone(),
            unread: Arc::default(),
            outgoing: Arc::default(),
            leaving: Arc::default(),
            changed: Arc::default(),
            index: words::open(services).await?,
            reworded: Arc::default(),
            fetching: Arc::default(),
            later: Arc::default(),
            snoozes: Arc::default(),
            ruled: Arc::default(),
            changes: broadcast::channel(256).0,
        })
    }

    /// After a change to `owner`'s mail: has the Maildir follow, and tells
    /// their open browsers and apps.
    pub(crate) fn tell(&self, owner: UserId) {
        self.changed.notify_one();
        self.reworded.notify_one();
        self.hint(HINT, owner);
        let _ = self.changes.send(owner);
    }

    pub(crate) fn hint(&self, kind: &'static str, owner: UserId) {
        self.live.send(Hint::person(kind, owner));
    }

    /// Keeps a new message for `owner`. When this returns, the message is
    /// safe on disk, and whoever sent it can be told so.
    pub async fn deliver(
        &self,
        owner: UserId,
        contents: impl AsyncRead + Unpin,
        new: New,
    ) -> Result<MessageId, Error> {
        let id = MessageId::generate();
        self.storage
            .store_for(
                owner,
                OWNER,
                &id.to_string(),
                // One byte more than fits, to tell when it's too large.
                contents.take(MAX_MESSAGE + 1),
                move |tx, blob| {
                    if blob.size > MAX_MESSAGE {
                        return Err(Error::TooLarge);
                    }
                    ensure_account(tx, owner)?;
                    let insertion = Insert {
                        id,
                        thread: ThreadId::generate(),
                        blob,
                        received: new.received,
                    };
                    insert(tx, owner, insertion)?;
                    for flag in new.flags {
                        set_flag(tx, id, flag, true)?;
                    }
                    let mailboxes = match new.mailboxes.is_empty() {
                        true => BTreeSet::from([role_id(tx, owner, Role::Inbox)?]),
                        false => new.mailboxes,
                    };
                    arrange(tx, owner, id, &mailboxes, &BTreeSet::new())
                },
            )
            .await?;
        self.unread.notify_one();
        self.tell(owner);
        Ok(id)
    }

    /// The whole message, as it arrived.
    pub async fn contents(&self, hash: ContentHash) -> Result<Vec<u8>, Error> {
        let mut contents = Vec::new();
        self.storage
            .open_contents(hash)
            .await?
            .read_to_end(&mut contents)
            .await
            .map_err(storage::Error::from)?;
        Ok(contents)
    }

    /// `owner`'s mailboxes: Inbox and the rest first, then their labels by
    /// name.
    pub async fn mailboxes(&self, owner: UserId) -> Result<Vec<Mailbox>, Error> {
        let mailboxes = self.read_mailboxes(owner).await?;
        if !mailboxes.is_empty() {
            return Ok(mailboxes);
        }
        self.db.write(move |tx| ensure_account(tx, owner)).await?;
        self.tell(owner);
        self.read_mailboxes(owner).await
    }

    async fn read_mailboxes(&self, owner: UserId) -> Result<Vec<Mailbox>, Error> {
        self.db
            .read(move |conn| {
                let mut mailboxes = conn
                    .prepare(
                        "SELECT b.id, b.role, b.name, count(m.id), count(m.id) - coalesce(sum(m.seen), 0)
                         FROM mail_mailboxes b
                         LEFT JOIN mail_placements p ON p.mailbox_id = b.id
                         LEFT JOIN mail_messages m ON m.id = p.message_id
                         WHERE b.owner_id = ?1
                         GROUP BY b.id ORDER BY b.name_key",
                    )?
                    .query_map([owner.as_uuid()], |row| {
                        Ok(Mailbox {
                            id: MailboxId::from_uuid(row.get(0)?),
                            role: role_from(row, 1)?,
                            name: row.get(2)?,
                            messages: row.get::<_, i64>(3)?.unsigned_abs(),
                            unseen: row.get::<_, i64>(4)?.unsigned_abs(),
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                // Stable, so labels stay by name.
                mailboxes.sort_by_key(|mailbox| (mailbox.role.is_none(), mailbox.role));
                Ok(mailboxes)
            })
            .await
    }

    /// One of `owner`'s mailboxes that everyone has.
    pub async fn mailbox(&self, owner: UserId, role: Role) -> Result<MailboxId, Error> {
        self.db
            .write(move |tx| {
                ensure_account(tx, owner)?;
                role_id(tx, owner, role)
            })
            .await
    }

    /// Makes a label, and the ones it's nested in that don't exist yet.
    pub async fn make_label(&self, owner: UserId, name: &str) -> Result<MailboxId, Error> {
        let name = label_name(name)?;
        let id = self
            .db
            .write(move |tx| {
                ensure_account(tx, owner)?;
                if mailbox_named(tx, owner, &name)?.is_some() {
                    return Err(Error::LabelTaken);
                }
                make_parents(tx, owner, &name)?;
                let id = insert_mailbox(tx, owner, None, &name)?;
                check_label_count(tx, owner)?;
                Ok(id)
            })
            .await?;
        self.tell(owner);
        Ok(id)
    }

    /// Renames a label, and the ones nested in it.
    pub async fn rename_label(
        &self,
        owner: UserId,
        id: MailboxId,
        name: &str,
    ) -> Result<(), Error> {
        let name = label_name(name)?;
        self.db
            .write(move |tx| {
                let (_, old) = label(tx, owner, id)?;
                if linked::is_inbox(tx, id)? {
                    return Err(Error::AccountInbox);
                }
                let family = label_and_nested(tx, owner, &old)?;
                let renamed: Vec<(MailboxId, String)> = family
                    .iter()
                    .map(|(id, nested)| (*id, format!("{name}{}", &nested[old.len()..])))
                    .collect();
                for (_, new) in &renamed {
                    label_name(new)?;
                    if let Some(other) = mailbox_named(tx, owner, new)?
                        && !family.iter().any(|(id, _)| *id == other)
                    {
                        return Err(Error::LabelTaken);
                    }
                }
                // Out of each other's way first, so Work/Old can become Work.
                for (id, _) in &renamed {
                    tx.execute(
                        "UPDATE mail_mailboxes SET name_key = '/' || hex(id), folder = '/' || hex(id)
                         WHERE id = ?1",
                        [id.as_uuid()],
                    )?;
                }
                make_parents(tx, owner, &name)?;
                for (id, new) in &renamed {
                    let folder = free_folder(tx, owner, new)?;
                    tx.execute(
                        "UPDATE mail_mailboxes SET name = ?2, name_key = ?3, folder = ?4
                         WHERE id = ?1",
                        (id.as_uuid(), new, new.to_lowercase(), folder),
                    )?;
                }
                check_label_count(tx, owner)?;
                next_modseq(tx, owner)?;
                Ok(())
            })
            .await?;
        self.tell(owner);
        Ok(())
    }

    /// Deletes a label, and the ones nested in it. Messages in no other
    /// mailbox go to Archive.
    pub async fn delete_label(&self, owner: UserId, id: MailboxId) -> Result<(), Error> {
        self.db
            .write(move |tx| {
                let (_, name) = label(tx, owner, id)?;
                let family: BTreeSet<MailboxId> = label_and_nested(tx, owner, &name)?
                    .into_iter()
                    .map(|(id, _)| id)
                    .collect();
                for id in &family {
                    if linked::is_inbox(tx, *id)? {
                        return Err(Error::AccountInbox);
                    }
                }
                let mut inside = BTreeSet::new();
                for id in &family {
                    inside.extend(messages_in(tx, *id)?);
                }
                for message in inside {
                    arrange(tx, owner, message, &BTreeSet::new(), &family)?;
                }
                for id in &family {
                    crate::rules::forget_label(tx, owner, *id)?;
                    tx.execute("DELETE FROM mail_mailboxes WHERE id = ?1", [id.as_uuid()])?;
                }
                next_modseq(tx, owner)?;
                Ok::<_, Error>(())
            })
            .await?;
        self.tell(owner);
        Ok(())
    }

    /// One of `owner`'s messages.
    pub async fn message(&self, owner: UserId, id: MessageId) -> Result<Message, Error> {
        self.select(owner, "m.id = ?2 LIMIT ?3", id.as_uuid(), 1)
            .await?
            .pop()
            .ok_or(Error::NotFound)
    }

    /// The newest messages in one of `owner`'s mailboxes.
    pub async fn messages(
        &self,
        owner: UserId,
        mailbox: MailboxId,
        limit: usize,
    ) -> Result<Vec<Message>, Error> {
        self.select(
            owner,
            "m.id IN (SELECT message_id FROM mail_placements WHERE mailbox_id = ?2
                      ORDER BY received_at DESC, message_id DESC LIMIT ?3)
             ORDER BY m.received_at DESC, m.id DESC",
            mailbox.as_uuid(),
            limit,
        )
        .await
    }

    /// A thread's messages, oldest first.
    pub async fn thread(&self, owner: UserId, id: ThreadId) -> Result<Vec<Message>, Error> {
        self.select(
            owner,
            "m.thread_id = ?2 ORDER BY m.received_at, m.id LIMIT ?3",
            id.as_uuid(),
            usize::MAX,
        )
        .await
    }

    async fn select(
        &self,
        owner: UserId,
        which: &'static str,
        id: impl rusqlite::ToSql + Send + 'static,
        limit: usize,
    ) -> Result<Vec<Message>, Error> {
        self.db
            .read(move |conn| {
                let messages = conn
                    .prepare_cached(&format!(
                        "SELECT {MESSAGE_COLUMNS} FROM mail_messages m
                         WHERE m.owner_id = ?1 AND {which}"
                    ))?
                    .query_map(
                        (
                            owner.as_uuid(),
                            id,
                            i64::try_from(limit).unwrap_or(i64::MAX),
                        ),
                        message_from,
                    )?
                    .collect::<Result<_, _>>()?;
                Ok(messages)
            })
            .await
    }

    /// Adds flags to messages, and takes others off.
    pub async fn flag(
        &self,
        owner: UserId,
        messages: &[MessageId],
        add: &[Flag],
        remove: &[Flag],
    ) -> Result<(), Error> {
        let (messages, add, remove) = (messages.to_vec(), add.to_vec(), remove.to_vec());
        self.db
            .write(move |tx| {
                let modseq = next_modseq(tx, owner)?;
                for id in messages {
                    touch(tx, owner, id, modseq)?;
                    for flag in &remove {
                        set_flag(tx, id, *flag, false)?;
                    }
                    for flag in &add {
                        set_flag(tx, id, *flag, true)?;
                    }
                }
                Ok::<_, Error>(())
            })
            .await?;
        self.tell(owner);
        Ok(())
    }

    /// Puts messages in some of `owner`'s mailboxes, and takes them out of
    /// others, as the module's rules say (see [`crate::store`]).
    pub async fn arrange(
        &self,
        owner: UserId,
        messages: &[MessageId],
        add: &[MailboxId],
        remove: &[MailboxId],
    ) -> Result<(), Error> {
        let messages = messages.to_vec();
        let add: BTreeSet<_> = add.iter().copied().collect();
        let remove: BTreeSet<_> = remove.iter().copied().collect();
        self.db
            .write(move |tx| {
                let modseq = next_modseq(tx, owner)?;
                for id in messages {
                    touch(tx, owner, id, modseq)?;
                    arrange(tx, owner, id, &add, &remove)?;
                }
                Ok::<_, Error>(())
            })
            .await?;
        self.tell(owner);
        Ok(())
    }

    /// Deletes messages in Trash or Spam for good.
    pub async fn delete(&self, owner: UserId, messages: &[MessageId]) -> Result<(), Error> {
        for batch in messages.chunks(BATCH) {
            let batch = batch.to_vec();
            self.db
                .write(move |tx| {
                    let modseq = next_modseq(tx, owner)?;
                    for id in batch {
                        touch(tx, owner, id, modseq)?;
                        delete(tx, id)?;
                    }
                    Ok::<_, Error>(())
                })
                .await?;
            self.tell(owner);
        }
        Ok(())
    }

    /// Deletes everything that has been in Trash or Spam for more than
    /// `days`.
    pub async fn clear_old(&self, days: u32) -> Result<(), Error> {
        loop {
            let old: Vec<(UserId, MessageId)> = self
                .db
                .read(move |conn| {
                    conn.prepare(
                        "SELECT owner_id, id FROM mail_messages
                         WHERE removed_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)
                         LIMIT ?2",
                    )?
                    .query_map((format!("-{days} days"), BATCH as i64), |row| {
                        Ok((
                            UserId::from_uuid(row.get(0)?),
                            MessageId::from_uuid(row.get(1)?),
                        ))
                    })?
                    .collect::<Result<_, _>>()
                    .map_err(Error::from)
                })
                .await?;
            if old.is_empty() {
                return Ok(());
            }
            for (owner, id) in old {
                match self.delete(owner, &[id]).await {
                    // Someone deleted it, or took it out, a moment ago.
                    Ok(()) | Err(Error::NotFound | Error::NotInTrash) => {}
                    Err(err) => return Err(err),
                }
            }
        }
    }

    /// The next messages to read, oldest first, after `after`.
    pub(crate) async fn waiting(&self, after: Option<MessageId>) -> Result<Vec<Waiting>, Error> {
        self.db
            .read(move |conn| {
                let waiting = conn
                    .prepare_cached(
                        "SELECT id, blob FROM mail_messages
                         WHERE reader IS NULL AND id > ?1 ORDER BY id LIMIT ?2",
                    )?
                    .query_map(
                        (
                            // Every ID sorts after nothing.
                            after
                                .map(|id| id.as_uuid().as_bytes().to_vec())
                                .unwrap_or_default(),
                            BATCH as i64,
                        ),
                        |row| {
                            Ok(Waiting {
                                id: MessageId::from_uuid(row.get(0)?),
                                hash: hash_from(row, 1)?,
                            })
                        },
                    )?
                    .collect::<Result<_, _>>()?;
                Ok(waiting)
            })
            .await
    }

    /// Keeps what a message says, and puts it in its thread.
    pub(crate) async fn was_read(&self, id: MessageId, read: Read) -> Result<(), Error> {
        let owner = self
            .db
            .write(move |tx| {
                let Some(owner) = owner_of(tx, id)? else {
                    return Ok(None); // Deleted meanwhile.
                };
                let modseq = next_modseq(tx, owner)?;
                tx.execute(
                    "UPDATE mail_messages SET modseq = ?2 WHERE id = ?1",
                    (id.as_uuid(), modseq),
                )?;
                drafts::keep_details(tx, id, &read)?;
                threads::join(tx, owner, id, &read, modseq)?;
                crate::snooze::joined(tx, owner, id)?;
                Ok::<_, Error>(Some(owner))
            })
            .await?;
        if let Some(owner) = owner {
            self.reworded.notify_one();
            self.ruled.notify_one();
            self.hint(HINT, owner);
        }
        Ok(())
    }

    /// Notes that a message couldn't be read. Returns whether it should be
    /// tried again.
    pub(crate) async fn not_read(&self, id: MessageId) -> Result<bool, Error> {
        // One given up on still has its rules run, which match nothing.
        self.ruled.notify_one();
        self.db
            .write(move |tx| {
                tx.execute(
                    "UPDATE mail_messages SET tries = tries + 1,
                         reader = CASE WHEN tries + 1 >= ?2 THEN ?3 END
                     WHERE id = ?1",
                    (id.as_uuid(), READ_TRIES, READER),
                )?;
                Ok(tx
                    .query_row(
                        "SELECT reader IS NULL FROM mail_messages WHERE id = ?1",
                        [id.as_uuid()],
                        |row| row.get(0),
                    )
                    .optional()?
                    .unwrap_or(false))
            })
            .await
    }
}

/// How much space everyone's mail takes.
pub(crate) async fn size(db: &Database) -> Result<u64, Error> {
    db.read(|conn| {
        Ok(conn.query_row(
            "SELECT coalesce(sum(size), 0) FROM mail_messages",
            [],
            |row| row.get::<_, i64>(0),
        )?)
    })
    .await
    .map(i64::unsigned_abs)
}

/// Gives `owner` the mailboxes everyone has, the first time they need them.
pub(crate) fn ensure_account(tx: &Transaction<'_>, owner: UserId) -> Result<(), Error> {
    let made = tx.execute(
        concat!(
            "INSERT INTO mail_accounts (owner_id, created_at) VALUES (?1, ",
            sql_now!(),
            ") ON CONFLICT DO NOTHING"
        ),
        [owner.as_uuid()],
    )?;
    if made > 0 {
        for role in Role::ALL {
            insert_mailbox(tx, owner, Some(role), role.name())?;
        }
    }
    Ok(())
}

/// A message to keep.
pub(crate) struct Insert {
    pub id: MessageId,
    pub thread: ThreadId,
    pub blob: Blob,
    /// `None` for now.
    pub received: Option<SystemTime>,
}

/// Records a message whose contents are being stored. It isn't in any
/// mailbox until [`arrange`] puts it in one. Returns the change's number.
pub(crate) fn insert(tx: &Transaction<'_>, owner: UserId, new: Insert) -> Result<i64, Error> {
    let modseq = next_modseq(tx, owner)?;
    let received = new.received.map(|at| {
        let at = at.min(SystemTime::now());
        at.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
    });
    tx.execute(
        concat!(
            "INSERT INTO mail_messages
                 (id, owner_id, thread_id, blob, size, received_at, modseq)
             VALUES (?1, ?2, ?3, ?4, ?5,
                 coalesce(strftime('%Y-%m-%dT%H:%M:%fZ', ?6, 'unixepoch'), ",
            sql_now!(),
            "), ?7)"
        ),
        (
            new.id.as_uuid(),
            owner.as_uuid(),
            new.thread.as_uuid(),
            &new.blob.hash.0[..],
            i64::try_from(new.blob.size).unwrap_or(i64::MAX),
            received,
            modseq,
        ),
    )?;
    Ok(modseq)
}

fn insert_mailbox(
    tx: &Transaction<'_>,
    owner: UserId,
    role: Option<Role>,
    name: &str,
) -> Result<MailboxId, Error> {
    let id = MailboxId::generate();
    let folder = match role {
        Some(Role::Inbox) => String::new(),
        _ => free_folder(tx, owner, name)?,
    };
    // Always higher than any before, even for two made in one second, so a
    // mail app never takes a new mailbox for one it knew.
    let uid_validity: i64 = tx.query_row(
        "UPDATE mail_accounts SET uid_validity = max(uid_validity + 1, unixepoch())
         WHERE owner_id = ?1 RETURNING uid_validity",
        [owner.as_uuid()],
        |row| row.get(0),
    )?;
    tx.execute(
        concat!(
            "INSERT INTO mail_mailboxes
                 (id, owner_id, role, name, name_key, folder, uid_validity, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ",
            sql_now!(),
            ")"
        ),
        (
            id.as_uuid(),
            owner.as_uuid(),
            role.map(Role::as_str),
            name,
            name.to_lowercase(),
            folder,
            uid_validity,
        ),
    )?;
    Ok(id)
}

/// A folder in the Maildir for a mailbox called `name`, with a number when
/// two names give the same one.
fn free_folder(tx: &Transaction<'_>, owner: UserId, name: &str) -> Result<String, Error> {
    let wanted = folder_name(name);
    let mut folder = wanted.clone();
    let mut number = 2;
    while tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM mail_mailboxes WHERE owner_id = ?1 AND folder = ?2)",
        (owner.as_uuid(), &folder),
        |row| row.get(0),
    )? {
        folder = format!("{wanted}-{number}");
        number += 1;
    }
    Ok(folder)
}

/// Checks a label's name, and tidies the spaces around each part of it.
fn label_name(name: &str) -> Result<String, Error> {
    let parts: Vec<&str> = name.split('/').map(str::trim).collect();
    let name = parts.join("/");
    if parts.iter().any(|part| part.is_empty())
        || name.chars().count() > MAX_LABEL
        || name.chars().any(char::is_control)
    {
        return Err(Error::LabelName);
    }
    Ok(name)
}

/// The label `name`, made with the ones it's nested in if it doesn't exist,
/// for mail brought from elsewhere. `None` if the name can't be a label's,
/// is a mailbox everyone has, or the person has as many labels as they can.
pub(crate) fn label_named(
    tx: &Transaction<'_>,
    owner: UserId,
    name: &str,
) -> Result<Option<MailboxId>, Error> {
    let Ok(name) = label_name(name) else {
        return Ok(None);
    };
    if let Some(id) = mailbox_named(tx, owner, &name)? {
        let is_label: bool = tx.query_row(
            "SELECT role IS NULL FROM mail_mailboxes WHERE id = ?1",
            [id.as_uuid()],
            |row| row.get(0),
        )?;
        return Ok(is_label.then_some(id));
    }
    let parents = name.matches('/').count() as i64;
    let labels: i64 = tx.query_row(
        "SELECT count(*) FROM mail_mailboxes WHERE owner_id = ?1 AND role IS NULL",
        [owner.as_uuid()],
        |row| row.get(0),
    )?;
    if labels + parents + 1 > MAX_LABELS {
        return Ok(None);
    }
    make_parents(tx, owner, &name)?;
    Ok(Some(insert_mailbox(tx, owner, None, &name)?))
}

/// The Inbox for an account elsewhere, named after its address, with a
/// number if a label has that name.
pub(crate) fn make_inbox(
    tx: &Transaction<'_>,
    owner: UserId,
    address: &str,
) -> Result<MailboxId, Error> {
    let mut name = address.to_owned();
    let mut number = 2;
    while mailbox_named(tx, owner, &name)?.is_some() {
        name = format!("{address} ({number})");
        number += 1;
    }
    insert_mailbox(tx, owner, None, &name)
}

/// Makes the labels that `name` is nested in, if they don't exist.
fn make_parents(tx: &Transaction<'_>, owner: UserId, name: &str) -> Result<(), Error> {
    for (end, _) in name.match_indices('/') {
        if mailbox_named(tx, owner, &name[..end])?.is_none() {
            insert_mailbox(tx, owner, None, &name[..end])?;
        }
    }
    Ok(())
}

fn check_label_count(tx: &Transaction<'_>, owner: UserId) -> Result<(), Error> {
    let labels: i64 = tx.query_row(
        "SELECT count(*) FROM mail_mailboxes WHERE owner_id = ?1 AND role IS NULL",
        [owner.as_uuid()],
        |row| row.get(0),
    )?;
    if labels > MAX_LABELS {
        return Err(Error::TooManyLabels);
    }
    Ok(())
}

fn mailbox_named(
    tx: &Transaction<'_>,
    owner: UserId,
    name: &str,
) -> Result<Option<MailboxId>, Error> {
    Ok(tx
        .query_row(
            "SELECT id FROM mail_mailboxes WHERE owner_id = ?1 AND name_key = ?2",
            (owner.as_uuid(), name.to_lowercase()),
            |row| Ok(MailboxId::from_uuid(row.get(0)?)),
        )
        .optional()?)
}

/// A label of `owner`'s by its ID, and its name. Other mailboxes are
/// refused.
pub(crate) fn label(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MailboxId,
) -> Result<(MailboxId, String), Error> {
    let (role, name): (Option<String>, String) = tx
        .query_row(
            "SELECT role, name FROM mail_mailboxes WHERE owner_id = ?1 AND id = ?2",
            (owner.as_uuid(), id.as_uuid()),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(Error::NoMailbox)?;
    match role {
        None => Ok((id, name)),
        Some(_) => Err(Error::NotALabel),
    }
}

/// The label called `name` and the ones nested in it, with their names.
fn label_and_nested(
    tx: &Transaction<'_>,
    owner: UserId,
    name: &str,
) -> Result<Vec<(MailboxId, String)>, Error> {
    let key = name.to_lowercase();
    let inside = format!("{key}/");
    let mut labels: Vec<(MailboxId, String)> = tx
        .prepare("SELECT id, name FROM mail_mailboxes WHERE owner_id = ?1 AND role IS NULL")?
        .query_map([owner.as_uuid()], |row| {
            Ok((MailboxId::from_uuid(row.get(0)?), row.get(1)?))
        })?
        .collect::<Result<_, _>>()?;
    labels.retain(|(_, name)| {
        let name = name.to_lowercase();
        name == key || name.starts_with(&inside)
    });
    Ok(labels)
}

pub(crate) fn role_id(tx: &Transaction<'_>, owner: UserId, role: Role) -> Result<MailboxId, Error> {
    Ok(tx.query_row(
        "SELECT id FROM mail_mailboxes WHERE owner_id = ?1 AND role = ?2",
        (owner.as_uuid(), role.as_str()),
        |row| Ok(MailboxId::from_uuid(row.get(0)?)),
    )?)
}

fn messages_in(tx: &Transaction<'_>, mailbox: MailboxId) -> Result<Vec<MessageId>, Error> {
    Ok(tx
        .prepare_cached("SELECT message_id FROM mail_placements WHERE mailbox_id = ?1")?
        .query_map([mailbox.as_uuid()], |row| {
            Ok(MessageId::from_uuid(row.get(0)?))
        })?
        .collect::<Result<_, _>>()?)
}

pub(crate) fn next_modseq(tx: &Transaction<'_>, owner: UserId) -> Result<i64, Error> {
    tx.query_row(
        "UPDATE mail_accounts SET modseq = modseq + 1 WHERE owner_id = ?1 RETURNING modseq",
        [owner.as_uuid()],
        |row| row.get(0),
    )
    .optional()?
    // Someone without mail has no messages or labels to change.
    .ok_or(Error::NotFound)
}

/// Marks one of `owner`'s messages as changing, for the Maildir and for
/// telling what changed. Someone else's is refused as if it weren't there.
pub(crate) fn touch(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    modseq: i64,
) -> Result<(), Error> {
    let found = tx.execute(
        "UPDATE mail_messages SET modseq = ?3 WHERE id = ?1 AND owner_id = ?2",
        (id.as_uuid(), owner.as_uuid(), modseq),
    )?;
    if found == 0 {
        return Err(Error::NotFound);
    }
    maildir::note(tx, owner, id)?;
    Ok(())
}

fn owner_of(tx: &Transaction<'_>, id: MessageId) -> Result<Option<UserId>, Error> {
    Ok(tx
        .query_row(
            "SELECT owner_id FROM mail_messages WHERE id = ?1",
            [id.as_uuid()],
            |row| Ok(UserId::from_uuid(row.get(0)?)),
        )
        .optional()?)
}

pub(crate) fn set_flag(
    tx: &Transaction<'_>,
    id: MessageId,
    flag: Flag,
    on: bool,
) -> Result<(), Error> {
    tx.execute(
        &format!(
            "UPDATE mail_messages SET {} = ?2 WHERE id = ?1",
            flag.column()
        ),
        (id.as_uuid(), on),
    )?;
    if on && flag == Flag::Seen {
        // It's no longer news, even if it's marked unread again.
        tx.execute(
            "UPDATE mail_messages SET bell = NULL WHERE id = ?1 AND bell IS NOT NULL",
            [id.as_uuid()],
        )?;
    }
    Ok(())
}

/// Works out which mailboxes a message ends up in, and puts it there. A
/// message that comes into an Inbox brings back the rest of its
/// conversation if it was snoozed.
pub(crate) fn arrange(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    add: &BTreeSet<MailboxId>,
    remove: &BTreeSet<MailboxId>,
) -> Result<(), Error> {
    if arrange_only(tx, owner, id, add, remove)? {
        crate::snooze::arrived(tx, owner, id)?;
    }
    Ok(())
}

/// [`arrange`], without waking anything. Returns whether the message came
/// into an Inbox.
pub(crate) fn arrange_only(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    add: &BTreeSet<MailboxId>,
    remove: &BTreeSet<MailboxId>,
) -> Result<bool, Error> {
    let roles: Vec<(MailboxId, Option<Role>)> = tx
        .prepare_cached("SELECT id, role FROM mail_mailboxes WHERE owner_id = ?1")?
        .query_map([owner.as_uuid()], |row| {
            Ok((MailboxId::from_uuid(row.get(0)?), role_from(row, 1)?))
        })?
        .collect::<Result<_, _>>()?;
    let known = |id: &MailboxId| roles.iter().any(|(known, _)| known == id);
    if !add.iter().chain(remove).all(known) {
        return Err(Error::NoMailbox);
    }
    let place = |role: Role| {
        roles
            .iter()
            .find(|(_, found)| *found == Some(role))
            .map(|(id, _)| *id)
            .expect("everyone has these mailboxes")
    };
    let exclusive = |ids: &BTreeSet<MailboxId>| {
        [Role::Trash, Role::Spam]
            .into_iter()
            .find(|role| role.is_exclusive() && ids.contains(&place(*role)))
    };
    let (inbox, archive) = (place(Role::Inbox), place(Role::Archive));
    let snoozed = place(Role::Snoozed);
    // Each account elsewhere has an Inbox too.
    let mut inboxes = linked::inboxes(tx, owner)?;
    inboxes.insert(inbox);

    let now: BTreeSet<MailboxId> = tx
        .prepare_cached("SELECT mailbox_id FROM mail_placements WHERE message_id = ?1")?
        .query_map([id.as_uuid()], |row| Ok(MailboxId::from_uuid(row.get(0)?)))?
        .collect::<Result<_, _>>()?;
    let was_removed = exclusive(&now);

    let mut then: BTreeSet<MailboxId>;
    if let Some(role) = exclusive(add) {
        then = BTreeSet::from([place(role)]);
    } else if was_removed.is_some() && !add.is_empty() {
        then = add - remove;
    } else if was_removed.is_some() && !now.is_disjoint(remove) {
        // Back to where it was, as far as that still exists.
        let came_from: Option<String> = tx.query_row(
            "SELECT came_from FROM mail_messages WHERE id = ?1",
            [id.as_uuid()],
            |row| row.get(0),
        )?;
        then = came_from
            .and_then(|json| serde_json::from_str::<BTreeSet<MailboxId>>(&json).ok())
            .unwrap_or_default();
        then.retain(|id| known(id) && !remove.contains(id));
    } else {
        then = &(&now | add) - remove;
    }
    // A message is in one of an Inbox, Snoozed, or Archive at a time.
    if add.contains(&snoozed) {
        then.retain(|id| !inboxes.contains(id) && *id != archive);
    } else if add.contains(&archive) {
        then.retain(|id| !inboxes.contains(id) && *id != snoozed);
    } else if !add.is_disjoint(&inboxes) {
        then.remove(&archive);
        then.remove(&snoozed);
    }
    if then.is_empty() {
        then.insert(archive);
    }

    match (was_removed, exclusive(&then)) {
        (None, Some(_)) => {
            // A message waiting to be sent doesn't go from Trash or Spam,
            // nor when it comes back.
            crate::later::stop(tx, id)?;
            // A snoozed one comes back to its Inbox rather than to a snooze
            // that may be long over.
            let mut back = now.clone();
            if back.remove(&snoozed) {
                back.insert(linked::inbox_of(tx, id)?.unwrap_or(inbox));
            }
            let came_from = serde_json::to_string(&back).expect("IDs are JSON");
            tx.execute(
                concat!(
                    "UPDATE mail_messages SET removed_at = ",
                    sql_now!(),
                    ", came_from = ?2 WHERE id = ?1"
                ),
                (id.as_uuid(), came_from),
            )?;
        }
        (Some(_), None) => {
            tx.execute(
                "UPDATE mail_messages SET removed_at = NULL, came_from = NULL WHERE id = ?1",
                [id.as_uuid()],
            )?;
        }
        _ => {}
    }
    for gone in &now - &then {
        tx.prepare_cached("DELETE FROM mail_placements WHERE mailbox_id = ?1 AND message_id = ?2")?
            .execute((gone.as_uuid(), id.as_uuid()))?;
    }
    for new in &then - &now {
        let uid: i64 = tx
            .prepare_cached(
                "UPDATE mail_mailboxes SET uid_next = uid_next + 1 WHERE id = ?1
                 RETURNING uid_next - 1",
            )?
            .query_row([new.as_uuid()], |row| row.get(0))?;
        tx.prepare_cached(
            "INSERT INTO mail_placements (mailbox_id, message_id, uid, received_at)
             SELECT ?1, id, ?3, received_at FROM mail_messages WHERE id = ?2",
        )?
        .execute((new.as_uuid(), id.as_uuid(), uid))?;
    }
    maildir::note(tx, owner, id)?;
    Ok(now.is_disjoint(&inboxes) && !then.is_disjoint(&inboxes))
}

/// Deletes one message in Trash or Spam for good, with its contents. The
/// caller has already noted the change.
pub(crate) fn delete(tx: &Transaction<'_>, id: MessageId) -> Result<(), Error> {
    let removed: bool = tx.query_row(
        "SELECT removed_at IS NOT NULL FROM mail_messages WHERE id = ?1",
        [id.as_uuid()],
        |row| row.get(0),
    )?;
    if !removed {
        return Err(Error::NotInTrash);
    }
    erase(tx, id)
}

/// Deletes one message for good, wherever it is.
pub(crate) fn erase(tx: &Transaction<'_>, id: MessageId) -> Result<(), Error> {
    let (owner, thread) = tx.query_row(
        "SELECT owner_id, thread_id FROM mail_messages WHERE id = ?1",
        [id.as_uuid()],
        |row| {
            Ok((
                UserId::from_uuid(row.get(0)?),
                ThreadId::from_uuid(row.get(1)?),
            ))
        },
    )?;
    drafts::release_all(tx, id)?;
    tx.execute("DELETE FROM mail_messages WHERE id = ?1", [id.as_uuid()])?;
    threads::forget_if_empty(tx, owner, thread)?;
    Ok(())
}

pub(crate) fn role_from(row: &Row<'_>, column: usize) -> rusqlite::Result<Option<Role>> {
    let role: Option<String> = row.get(column)?;
    Ok(role.and_then(|role| Role::parse(&role)))
}

pub(crate) fn hash_from(row: &Row<'_>, column: usize) -> rusqlite::Result<ContentHash> {
    Ok(ContentHash(row.get(column)?))
}

/// What [`message_from`] reads, of `mail_messages m`.
pub(crate) const MESSAGE_COLUMNS: &str =
    "m.id, m.thread_id, m.blob, m.size, m.received_at, m.details, m.reader,
     m.seen, m.starred, m.answered, m.forwarded, m.draft,
     (SELECT group_concat(hex(p.mailbox_id)) FROM mail_placements p WHERE p.message_id = m.id)";

/// How many columns that is, for a query that adds its own.
pub(crate) const MESSAGE_COLUMN_COUNT: usize = 13;

/// The mailboxes in a list of IDs that SQLite joined.
pub(crate) fn mailbox_ids(joined: Option<&str>) -> BTreeSet<MailboxId> {
    joined
        .into_iter()
        .flat_map(|ids| ids.split(','))
        .filter_map(|id| id.parse().ok())
        .collect()
}

pub(crate) fn message_from(row: &Row<'_>) -> rusqlite::Result<Message> {
    let details: Option<String> = row.get(5)?;
    let given_up = row.get::<_, Option<u32>>(6)?.is_some();
    let mut flags = BTreeSet::new();
    for (column, flag) in (7..).zip(Flag::ALL) {
        if row.get(column)? {
            flags.insert(flag);
        }
    }
    let mailboxes: Option<String> = row.get(12)?;
    Ok(Message {
        id: MessageId::from_uuid(row.get(0)?),
        thread: ThreadId::from_uuid(row.get(1)?),
        hash: hash_from(row, 2)?,
        size: row.get::<_, i64>(3)?.unsigned_abs(),
        received_at: row.get(4)?,
        flags,
        mailboxes: mailbox_ids(mailboxes.as_deref()),
        reading: match details.map(|json| serde_json::from_str(&json)) {
            Some(Ok(read)) => Reading::Done(Box::new(read)),
            _ if given_up => Reading::Failed,
            _ => Reading::Waiting,
        },
    })
}
