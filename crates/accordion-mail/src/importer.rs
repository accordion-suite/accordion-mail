//! Keeps Gmail's mail from Google Takeout (decision 44, step 4), as
//! [`crate::gmail`] reads it in the sandbox.
//!
//! Messages are kept a batch at a time, flushed to disk together, since
//! one at a time takes about 41 ms each, which is over an hour for 100,000.
//! Each comes with what Mail would otherwise read in the background, so
//! it's in its conversation and found by search at once.
//!
//! Gmail's labels become Mail's: Inbox, Sent, Spam, and Trash as Mail's
//! own, starred and unread as they were, Gmail's categories as Mail's, and
//! the person's own labels as labels, nested where theirs were. Gmail's
//! Important marker is left out.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use accordion_core::db::Migration;
use accordion_core::db::rusqlite::Transaction;
use accordion_core::storage::Blob;
use accordion_core::takeout::imports::BoxFuture;
use accordion_core::takeout::{Importer, Importing, ItemError, Unpacked, escape};
use accordion_types::{ItemId, MailboxId, MessageId, ThreadId, UserId};
use sha2::{Digest, Sha256};

use crate::gmail::{self, Found};
use crate::store::{
    Error, Flag, Insert, Role, Store, arrange, ensure_account, insert, label_named, role_id,
    set_flag,
};
use crate::tabs::{self, Tab};
use crate::{OWNER, drafts, threads};

pub(crate) const MIGRATION: Migration = Migration {
    version: 15,
    name: "Bring mail from Gmail, with its categories",
    sql: "
        -- Gmail's categories, for mail that isn't in Primary.
        ALTER TABLE mail_messages ADD COLUMN category TEXT
            CHECK (category IN ('promotions', 'social', 'updates', 'forums'));

        -- Messages brought from elsewhere, so they're brought once, even
        -- from a newer export or when fetched from the account too, and
        -- not again after they're deleted here.
        CREATE TABLE mail_imported (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            -- Where from: 'gmail'.
            source TEXT NOT NULL,
            -- Gmail's ID for the message, or a hash of it without one.
            key TEXT NOT NULL,
            PRIMARY KEY (owner_id, source, key)
        ) STRICT, WITHOUT ROWID;
    ",
};

/// Where [`mail_imported`] says a message came from.
const GMAIL: &str = "gmail";

/// The most messages kept in one go, and the most bytes.
const BATCH_MESSAGES: usize = 500;
const BATCH_BYTES: usize = 32 << 20;

/// The report's headings.
const TOO_LARGE: &str = "Messages larger than 64 MB";
const UNREAD_LABELS: &str = "Labels that couldn't come over";

/// Gmail's label for drafts, which come over as a label of their own, since
/// they're whole messages rather than drafts Mail can go on writing.
const DRAFTS_LABEL: &str = "Drafts from Gmail";
const CHATS_LABEL: &str = "Chats";

/// Gmail's mail, while Mail is on.
pub(crate) struct GmailImporter {
    store: Store,
}

impl GmailImporter {
    pub(crate) fn new(store: Store) -> Self {
        Self { store }
    }
}

impl Importer for GmailImporter {
    fn product(&self) -> &'static str {
        gmail::PRODUCT
    }

    fn app(&self) -> &'static str {
        "Mail"
    }

    fn brought(&self, count: u64) -> String {
        match count {
            1 => "1 message from Gmail, in Mail".to_owned(),
            count => format!("{count} messages from Gmail, in Mail"),
        }
    }

    fn label(&self, item: &Unpacked) -> String {
        escape(item.fields["name"].as_str().unwrap_or("Gmail"))
    }

    fn store<'a>(
        &'a self,
        item: &'a Unpacked,
        importing: &'a Importing,
    ) -> BoxFuture<'a, Result<Option<ItemId>, ItemError>> {
        Box::pin(self.import(item, importing))
    }
}

/// A message read and waiting for its batch.
struct Waiting {
    key: String,
    found: Found,
    contents: Vec<u8>,
}

/// What an import brought, for the report.
#[derive(Default)]
struct Tally {
    brought: u64,
    already: u64,
    too_large: u64,
    labels: BTreeSet<String>,
}

impl GmailImporter {
    async fn import(
        &self,
        item: &Unpacked,
        importing: &Importing,
    ) -> Result<Option<ItemId>, ItemError> {
        let file = item
            .files
            .iter()
            .find(|file| file.entry.is_some())
            .ok_or_else(|| ItemError::NotConverted("It has no mail.".to_owned()))?;
        let owner = importing.person();
        let (mut connection, streaming) = importing.stream(file, gmail::COMMAND, &[]).await?;
        let mut stopping = std::pin::pin!(importing.stopping());
        let mut batch: Vec<Waiting> = Vec::new();
        let mut bytes = 0;
        let mut seen = HashSet::new();
        let mut tally = Tally::default();
        let ended = loop {
            let next = tokio::select! {
                next = gmail::receive(&mut connection) => next,
                () = &mut stopping => break Err(ItemError::Stop(
                    "Accordion stopped during the import.".to_owned(),
                )),
            };
            let (found, contents) = match next {
                Ok(Some(next)) => next,
                Ok(None) => break Ok(()),
                Err(err) => break Err(ItemError::Stop(escape(&err.to_string()))),
            };
            if file.size > 0 {
                importing
                    .progress(found.offset as f64 / file.size as f64)
                    .await;
            }
            if found.too_large {
                tally.too_large += 1;
                importing.report(TOO_LARGE, describe(&found));
                continue;
            }
            let key = match &found.gmail_id {
                Some(id) => id.clone(),
                None => format!(
                    "sha256:{}",
                    Sha256::digest(&contents)
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                ),
            };
            // Gmail lists a message once, but an export may not.
            if !seen.insert(key.clone()) {
                tally.already += 1;
                continue;
            }
            bytes += contents.len();
            batch.push(Waiting {
                key,
                found,
                contents,
            });
            if batch.len() >= BATCH_MESSAGES || bytes >= BATCH_BYTES {
                self.keep(owner, std::mem::take(&mut batch), &mut tally)
                    .await?;
                bytes = 0;
            }
        };
        // What was read before a stop is kept, so the next try passes it.
        let kept = self.keep(owner, batch, &mut tally).await;
        drop(connection);
        let finished = streaming.finish().await;
        ended?;
        kept?;
        finished.map_err(ItemError::Stop)?;
        for label in &tally.labels {
            importing.report(UNREAD_LABELS, escape(label));
        }
        if tally.already > 0 {
            importing.report(
                "Messages already here",
                match tally.already {
                    1 => "1 message was already here, so it was skipped.".to_owned(),
                    count => format!("{count} messages were already here, so they were skipped."),
                },
            );
        }
        importing.count_as(tally.brought);
        Ok(None)
    }

    /// Keeps a batch of messages, leaving out those brought before.
    async fn keep(
        &self,
        owner: UserId,
        batch: Vec<Waiting>,
        tally: &mut Tally,
    ) -> Result<(), ItemError> {
        if batch.is_empty() {
            return Ok(());
        }
        let keys: Vec<String> = batch.iter().map(|waiting| waiting.key.clone()).collect();
        let here: HashSet<String> = self
            .store
            .db
            .read(move |conn| {
                let mut find = conn.prepare_cached(
                    "SELECT 1 FROM mail_imported WHERE owner_id = ?1 AND source = ?2 AND key = ?3",
                )?;
                let mut here = HashSet::new();
                for key in keys {
                    if find.exists((owner.as_uuid(), GMAIL, &key))? {
                        here.insert(key);
                    }
                }
                Ok::<_, Error>(here)
            })
            .await
            .map_err(stop)?;
        let (old, new): (Vec<Waiting>, Vec<Waiting>) = batch
            .into_iter()
            .partition(|waiting| here.contains(&waiting.key));
        tally.already += old.len() as u64;
        if new.is_empty() {
            return Ok(());
        }
        let ids: Vec<MessageId> = new.iter().map(|_| MessageId::generate()).collect();
        let contents: Vec<(String, Vec<u8>)> = new
            .iter()
            .zip(&ids)
            .map(|(waiting, id)| (id.to_string(), waiting.contents.clone()))
            .collect();
        let about: Vec<(MessageId, String, Found)> = new
            .into_iter()
            .zip(ids)
            .map(|(waiting, id)| (id, waiting.key, waiting.found))
            .collect();
        let count = about.len() as u64;
        let refused = self
            .store
            .storage
            .store_many_for(owner, OWNER, contents, move |tx, blobs| {
                ensure_account(tx, owner)?;
                let mut labels = Labels::default();
                for ((id, key, found), blob) in about.iter().zip(blobs) {
                    keep_one(tx, owner, *id, key, found, blob, &mut labels)?;
                }
                Ok::<_, Error>(labels.refused)
            })
            .await
            .map_err(|err| match err {
                Error::Storage(err) => ItemError::from(err),
                err => stop(err),
            })?;
        tally.labels.extend(refused);
        tally.brought += count;
        self.store.unread.notify_one();
        self.store.tell(owner);
        Ok(())
    }
}

fn stop(err: Error) -> ItemError {
    match err {
        Error::Storage(err) => ItemError::from(err),
        err => ItemError::Stop(escape(&err.to_string())),
    }
}

/// A message too large to keep, for the report.
fn describe(found: &Found) -> String {
    match found.received {
        Some(at) => format!("A message received {}", day(at)),
        None => "A message with no date".to_owned(),
    }
}

/// A day such as `2026-01-31`, for the report.
fn day(at: i64) -> String {
    let days = at.div_euclid(86_400);
    // From days since 1970 to a date in the Gregorian calendar.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let of_era = z - era * 146_097;
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Labels found or made in one batch.
#[derive(Default)]
struct Labels {
    ids: HashMap<String, Option<MailboxId>>,
    /// Labels that couldn't be made, such as past the most a person can
    /// have.
    refused: BTreeSet<String>,
}

impl Labels {
    fn get(
        &mut self,
        tx: &Transaction<'_>,
        owner: UserId,
        name: &str,
    ) -> Result<Option<MailboxId>, Error> {
        let key = name.to_lowercase();
        if let Some(&id) = self.ids.get(&key) {
            return Ok(id);
        }
        let id = label_named(tx, owner, name)?;
        if id.is_none() {
            self.refused.insert(name.to_owned());
        }
        self.ids.insert(key, id);
        Ok(id)
    }
}

/// What one of Gmail's labels is to Mail.
#[derive(Debug, PartialEq, Eq)]
enum Meaning {
    Mailbox(Role),
    Label(String),
    /// One of Gmail's categories, Primary too.
    Category(Tab),
    Starred,
    Unread,
    Archived,
    /// Gmail's own, with nothing like it in Mail, such as Important.
    Nothing,
}

/// What `label` is to Mail. Gmail's system labels are in English in the
/// export. A label of the person's that has the name of one of Mail's
/// mailboxes gets "(Gmail)" after it.
fn meaning(label: &str) -> Meaning {
    match label.to_lowercase().as_str() {
        "inbox" => Meaning::Mailbox(Role::Inbox),
        "sent" => Meaning::Mailbox(Role::Sent),
        "spam" => Meaning::Mailbox(Role::Spam),
        "trash" => Meaning::Mailbox(Role::Trash),
        "draft" | "drafts" => Meaning::Label(DRAFTS_LABEL.to_owned()),
        "chat" | "chats" => Meaning::Label(CHATS_LABEL.to_owned()),
        "archived" => Meaning::Archived,
        "starred" => Meaning::Starred,
        "unread" => Meaning::Unread,
        "category promotions" => Meaning::Category(Tab::Promotions),
        "category social" => Meaning::Category(Tab::Social),
        "category updates" => Meaning::Category(Tab::Updates),
        "category forums" => Meaning::Category(Tab::Forums),
        "category personal" | "category primary" => Meaning::Category(Tab::Primary),
        "opened" | "important" => Meaning::Nothing,
        lower if Role::ALL.iter().any(|role| role.as_str() == lower) => {
            Meaning::Label(format!("{label} (Gmail)"))
        }
        _ => Meaning::Label(label.to_owned()),
    }
}

/// Keeps one message, in the transaction that keeps its contents.
fn keep_one(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    key: &str,
    found: &Found,
    blob: Blob,
    labels: &mut Labels,
) -> Result<(), Error> {
    let thread = match &found.thread {
        Some(thread) => gmail_thread(owner, thread),
        None => ThreadId::generate(),
    };
    let received = found
        .received
        .or_else(|| found.details.as_ref().and_then(|details| details.sent_at))
        .and_then(|at| u64::try_from(at).ok())
        .map(|at| UNIX_EPOCH + Duration::from_secs(at));
    let modseq = insert(
        tx,
        owner,
        Insert {
            id,
            thread,
            blob,
            received: received.or(Some(SystemTime::now())),
        },
    )?;

    let mut boxes = BTreeSet::new();
    let (mut removed, mut category) = (None, None);
    let (mut starred, mut unread, mut archived, mut own) = (false, false, false, false);
    for label in &found.labels {
        match meaning(label) {
            Meaning::Mailbox(role @ (Role::Spam | Role::Trash)) => removed = Some(role),
            Meaning::Mailbox(role) => {
                boxes.insert(role_id(tx, owner, role)?);
            }
            Meaning::Label(name) => {
                own |= name == DRAFTS_LABEL || name == CHATS_LABEL;
                if let Some(label) = labels.get(tx, owner, &name)? {
                    boxes.insert(label);
                }
            }
            Meaning::Category(name) => category = Some(name),
            Meaning::Starred => starred = true,
            Meaning::Unread => unread = true,
            Meaning::Archived => archived = true,
            Meaning::Nothing => {}
        }
    }
    // Out of Inbox is in Archive, as in Gmail, but what the person sent
    // stays only in Sent, as Mail keeps it.
    let (inbox, sent) = (
        role_id(tx, owner, Role::Inbox)?,
        role_id(tx, owner, Role::Sent)?,
    );
    if archived {
        boxes.remove(&inbox);
    }
    if !boxes.contains(&inbox) && !boxes.contains(&sent) {
        boxes.insert(role_id(tx, owner, Role::Archive)?);
    }
    set_flag(tx, id, Flag::Seen, !unread)?;
    if starred {
        set_flag(tx, id, Flag::Starred, true)?;
    }
    arrange(tx, owner, id, &boxes, &BTreeSet::new())?;
    // Spam and Trash keep where it was, for taking it out again.
    if let Some(role) = removed {
        arrange(
            tx,
            owner,
            id,
            &BTreeSet::from([role_id(tx, owner, role)?]),
            &BTreeSet::new(),
        )?;
    }
    let tab = category.unwrap_or(Tab::Primary);
    tabs::set(tx, id, tab)?;
    // Gmail's categories teach the sorter what each tab is like, from mail
    // the person got and kept, up to so many of each.
    own |= boxes.contains(&sent);
    if !own
        && removed.is_none()
        && !found.words.is_empty()
        && tabs::learned_of(tx, owner, tab)? < tabs::IMPORT_TEACHES
    {
        tabs::learn_one(tx, owner, id, Some(tab), Some(&found.words))?;
    }
    if let Some(details) = &found.details {
        let details = details.clone().shortened();
        drafts::keep_details(tx, id, &details)?;
        threads::join(tx, owner, id, &details, modseq)?;
        crate::snooze::joined(tx, owner, id)?;
    }
    tx.prepare_cached(
        "INSERT OR IGNORE INTO mail_imported (owner_id, source, key) VALUES (?1, ?2, ?3)",
    )?
    .execute((owner.as_uuid(), GMAIL, key))?;
    Ok(())
}

/// The conversation for Gmail's, the same in every import, so a message
/// brought later joins the ones brought before.
pub(crate) fn gmail_thread(owner: UserId, thread: &str) -> ThreadId {
    let hash = Sha256::new()
        .chain_update(owner.as_uuid().as_bytes())
        .chain_update(b"gmail thread ")
        .chain_update(thread.as_bytes())
        .finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash[..16]);
    ThreadId::from_uuid(uuid::Builder::from_custom_bytes(bytes).into_uuid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn understands_gmails_labels() {
        assert_eq!(meaning("INBOX"), Meaning::Mailbox(Role::Inbox));
        assert_eq!(meaning("Category Social"), Meaning::Category(Tab::Social));
        assert_eq!(meaning("Important"), Meaning::Nothing);
        assert_eq!(
            meaning("Archive"),
            Meaning::Label("Archive (Gmail)".to_owned())
        );
        assert_eq!(
            meaning("Work/Invoices"),
            Meaning::Label("Work/Invoices".to_owned())
        );
        assert_eq!(meaning("Draft"), Meaning::Label(DRAFTS_LABEL.to_owned()));
    }

    #[test]
    fn writes_days() {
        assert_eq!(day(0), "1970-01-01");
        assert_eq!(day(1_835_438_400), "2028-02-29");
        assert_eq!(day(-86_400), "1969-12-31");
    }

    #[test]
    fn keeps_gmails_conversations_apart_by_person() {
        let (sam, kim) = (UserId::generate(), UserId::generate());
        assert_eq!(gmail_thread(sam, "1"), gmail_thread(sam, "1"));
        assert_ne!(gmail_thread(sam, "1"), gmail_thread(sam, "2"));
        assert_ne!(gmail_thread(sam, "1"), gmail_thread(kim, "1"));
    }
}
