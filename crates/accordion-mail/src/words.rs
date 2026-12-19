//! The words in everyone's mail, for search.
//!
//! They're in an SQLite full-text index (FTS5) of Mail's own, in
//! `cache/mail-search.db`, as the text of files is in core's (decision 20
//! in the `accordion` repo's `docs/decisions`). Backups leave it out, since
//! it can be made again. It says which messages have which words, and
//! whose they are. Where a message is, and whether it's read, is only in
//! the main database, so a change to either shows in a search at once.
//!
//! Each change to what a message says leaves a row in `mail_words_waiting`
//! in the same transaction, put there by the database itself, and so does
//! deleting one. [`Indexer`] carries them out, newest messages first. Every
//! step can be done twice, so stopping at any point leaves only work to
//! repeat.
//!
//! A message's text is read in the sandbox, by the server's own program
//! answering [`COMMAND`]. Its subject, people, and files' names come from
//! what the reader found ([`crate::message`]).

use std::collections::BTreeSet;
use std::time::Duration;

use accordion_core::db::rusqlite::{self, OptionalExtension, Transaction};
use accordion_core::db::{Database, Migration};
use accordion_core::thumbnails::Thumbnails;
use accordion_module::{Services, Stopping};
use accordion_types::{MessageId, UserId};
use ego_tree::iter::Edge;
use mail_parser::{MessageParser, PartKind};
use scraper::{Html, Node};

use crate::OWNER;
use crate::drafts::Draft;
use crate::message::{Person, Read, answer};
use crate::show::is_dropped;
use crate::store::{Error, Store, hash_from};

pub(crate) const MIGRATION: Migration = Migration {
    version: 6,
    name: "Find messages by their words, files, and time",
    sql: "
        -- Whether it has files, apart from pictures in its text.
        ALTER TABLE mail_messages ADD COLUMN files INTEGER NOT NULL DEFAULT 0
            CHECK (files IN (0, 1));
        UPDATE mail_messages SET files = 1 WHERE EXISTS (
            SELECT 1 FROM json_each(details, '$.attachments') file
            WHERE NOT coalesce(json_extract(file.value, '$.shown'), 0));
        CREATE INDEX mail_messages_files ON mail_messages (owner_id, received_at, id)
            WHERE files = 1;
        -- Holds all that a search by words looks at, so going through
        -- every message someone has stays quick.
        CREATE INDEX mail_messages_newest ON mail_messages (owner_id, received_at, id, thread_id)
            WHERE removed_at IS NULL;

        -- Messages whose words may be behind. `change` goes up with each
        -- change, so one made while the last is carried out isn't lost.
        CREATE TABLE mail_words_waiting (
            message_id BLOB PRIMARY KEY CHECK (length(message_id) = 16),
            change INTEGER NOT NULL DEFAULT 1,
            -- How many times its text couldn't be read.
            tries INTEGER NOT NULL DEFAULT 0
        ) STRICT, WITHOUT ROWID;
        -- Triggers, so no change can forget to say so. Deleting an account
        -- deletes its messages without Mail's code seeing each one.
        CREATE TRIGGER mail_words_changed AFTER UPDATE OF details ON mail_messages
        WHEN new.details IS NOT NULL BEGIN
            INSERT INTO mail_words_waiting (message_id) VALUES (new.id)
            ON CONFLICT (message_id) DO UPDATE SET change = change + 1, tries = 0;
        END;
        CREATE TRIGGER mail_words_gone AFTER DELETE ON mail_messages BEGIN
            INSERT INTO mail_words_waiting (message_id) VALUES (old.id)
            ON CONFLICT (message_id) DO UPDATE SET change = change + 1, tries = 0;
        END;
    ",
};

pub(crate) static INDEX_MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "Create the index",
    sql: "
        -- The messages in the index, numbered for it.
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY,
            message BLOB NOT NULL UNIQUE CHECK (length(message) = 16),
            owner BLOB NOT NULL CHECK (length(owner) = 16)
        ) STRICT;

        -- Who each is from and to, for finding someone's exactly.
        CREATE TABLE addresses (
            address TEXT NOT NULL,
            -- Whether they're who sent it.
            sender INTEGER NOT NULL CHECK (sender IN (0, 1)),
            id INTEGER NOT NULL REFERENCES messages (id) ON DELETE CASCADE,
            PRIMARY KEY (address, sender, id)
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX addresses_message ON addresses (id);

        -- What each says, by its number. Case and accents are ignored.
        CREATE VIRTUAL TABLE words USING fts5 (
            subject, sender, recipients, files, text,
            tokenize = 'unicode61 remove_diacritics 2'
        );
    ",
}];

/// The columns of `words` that a line in a search can come from.
pub(crate) const FILES_COLUMN: usize = 3;
pub(crate) const TEXT_COLUMN: usize = 4;

/// The kind of live hint someone's open searches get once new words can be
/// found.
const HINT: &str = "mail.search";

/// The command the server's program answers, with the message on standard
/// input.
pub const COMMAND: &str = "mail-words";

/// The most text kept from one message, about 500 pages.
const MAX_TEXT: usize = 1024 * 1024;

/// How many times a message's text is tried.
const TRIES: u32 = 3;

/// How long to wait before trying again.
const RETRY: Duration = Duration::from_secs(30);

/// How many waiting messages each look at the database fetches.
const BATCH: i64 = 50;

// Reading a message's text, in the sandbox.

/// Answers [`COMMAND`]: writes the text of the message on standard input.
/// Returns the exit code.
pub fn main() -> i32 {
    answer(|contents| {
        text(contents)
            .map(String::into_bytes)
            .ok_or("it isn't a message")
    })
}

/// What someone reading the message sees, as plain text.
pub(crate) fn text(contents: &[u8]) -> Option<String> {
    let message = MessageParser::default().parse(contents)?;
    let mut text = String::new();
    // The parts that are shown: the page rather than the plain text, when
    // there are both, since the plain one is often only an apology.
    for part in message.html_body() {
        let Some(own) = part.text() else { continue };
        match part.kind() {
            PartKind::Html => write_page(&mut text, &own),
            _ => text.push_str(&own),
        }
        text.push('\n');
        if text.len() > MAX_TEXT {
            break;
        }
    }
    Some(text)
}

/// Tags that can be in the middle of a word. Any other ends one.
const INLINE: &[&str] = &[
    "a", "abbr", "b", "bdi", "bdo", "big", "cite", "code", "del", "dfn", "em", "font", "i", "ins",
    "kbd", "mark", "q", "s", "samp", "small", "span", "strike", "strong", "sub", "sup", "time",
    "tt", "u", "var", "wbr",
];

/// Writes the words of a page, without its tags and what they hide.
fn write_page(text: &mut String, page: &str) {
    let html = Html::parse_document(page);
    let mut dropped = 0usize;
    for edge in html.tree.root().traverse() {
        let (Edge::Open(node) | Edge::Close(node)) = edge;
        match (node.value(), edge) {
            (Node::Text(own), Edge::Open(_)) if dropped == 0 => text.push_str(own),
            (Node::Element(element), edge) => {
                if is_dropped(element.name()) {
                    match edge {
                        Edge::Open(_) => dropped += 1,
                        Edge::Close(_) => dropped -= 1,
                    }
                }
                if !INLINE.contains(&element.name()) && !text.ends_with('\n') {
                    text.push('\n');
                }
            }
            _ => {}
        }
        if text.len() > MAX_TEXT {
            return;
        }
    }
}

/// `text` as the index keeps it: no longer than it needs, and without
/// characters that can't be seen, which would split words, or mark the
/// ones a search matched.
pub(crate) fn cleaned(text: &str) -> String {
    let mut kept = String::with_capacity(text.len().min(MAX_TEXT));
    for c in text.chars() {
        if kept.len() >= MAX_TEXT {
            break;
        }
        match c {
            // Where a word may break, and what newsletters fill their
            // previews with.
            '\u{ad}' | '\u{34f}' | '\u{200b}' | '\u{feff}' => {}
            '\n' => kept.push('\n'),
            c if c.is_control() => kept.push(' '),
            c => kept.push(c),
        }
    }
    kept
}

// Keeping the index.

pub(crate) struct Indexer {
    store: Store,
    thumbnails: Thumbnails,
}

/// A message whose words may be behind.
struct Behind {
    id: MessageId,
    change: i64,
    tries: u32,
    /// What it says, or `None` once it's deleted.
    says: Option<Says>,
}

struct Says {
    owner: UserId,
    read: Read,
    text: Text,
}

enum Text {
    /// A draft's, which Mail has at hand.
    Here(String),
    /// The message's, to be read in the sandbox.
    Stored(accordion_core::storage::ContentHash),
}

impl Indexer {
    pub(crate) fn new(store: Store, services: &Services) -> Self {
        Self {
            store,
            thumbnails: services.thumbnails.clone(),
        }
    }

    /// Keeps the index in step until Mail stops.
    pub(crate) async fn run(self, stopping: Stopping) {
        let mut stopping = std::pin::pin!(stopping.wait());
        if let Err(err) = self.store.compare_words().await {
            tracing::warn!(%err, "couldn't compare Mail's search index with its messages");
        }
        loop {
            let again = tokio::select! {
                round = self.round() => round.unwrap_or_else(|err| {
                    tracing::warn!(%err, "couldn't bring Mail's search index up to date");
                    true
                }),
                () = &mut stopping => return,
            };
            tokio::select! {
                () = self.store.reworded.notified() => {}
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

    /// Does everything that's waiting once. Returns whether some is left to
    /// try again.
    async fn round(&self) -> Result<bool, Error> {
        let mut again = false;
        let mut before = None;
        let mut owners = BTreeSet::new();
        loop {
            let behind = self.behind(before).await?;
            let Some(last) = behind.last() else {
                break;
            };
            before = Some(last.id);
            for message in behind {
                owners.extend(message.says.as_ref().map(|says| says.owner));
                again |= self.catch_up(message).await?;
            }
        }
        for owner in owners {
            self.store.hint(HINT, owner);
        }
        Ok(again)
    }

    /// The newest messages whose words may be behind, before `before`.
    async fn behind(&self, before: Option<MessageId>) -> Result<Vec<Behind>, Error> {
        self.store
            .db
            .read(move |conn| {
                conn.prepare_cached(
                    "SELECT w.message_id, w.change, w.tries, m.owner_id, m.blob, m.details, d.source
                     FROM mail_words_waiting w
                     LEFT JOIN mail_messages m ON m.id = w.message_id
                     LEFT JOIN mail_drafts d ON d.message_id = w.message_id
                     WHERE ?1 IS NULL OR w.message_id < ?1
                     ORDER BY w.message_id DESC LIMIT ?2",
                )?
                .query_map((before.map(|id| id.as_uuid()), BATCH), |row| {
                    let details: Option<String> = row.get(5)?;
                    let read = details.and_then(|json| serde_json::from_str(&json).ok());
                    let source: Option<String> = row.get(6)?;
                    let draft: Option<Draft> =
                        source.map(|json| serde_json::from_str(&json).unwrap_or_default());
                    Ok(Behind {
                        id: MessageId::from_uuid(row.get(0)?),
                        change: row.get(1)?,
                        tries: row.get(2)?,
                        says: match read {
                            Some(read) => Some(Says {
                                owner: UserId::from_uuid(row.get(3)?),
                                read,
                                text: match draft {
                                    Some(draft) => Text::Here(draft.text),
                                    None => Text::Stored(hash_from(row, 4)?),
                                },
                            }),
                            None => None,
                        },
                    })
                })?
                .collect::<Result<_, _>>()
                .map_err(Error::from)
            })
            .await
    }

    /// Brings one message's words up to date. Returns whether it should be
    /// tried again.
    async fn catch_up(&self, message: Behind) -> Result<bool, Error> {
        let Behind {
            id,
            change,
            tries,
            says,
        } = message;
        let mut again = false;
        match says {
            None => self.store.index.write(move |tx| forget(tx, id)).await?,
            Some(says) => {
                let text = match says.text {
                    Text::Here(text) => text,
                    Text::Stored(hash) => match self.text(hash).await {
                        Ok(text) => text,
                        Err(why) => {
                            tracing::warn!(%why, message = %id, "couldn't read a message's text for search");
                            again = tries + 1 < TRIES;
                            String::new()
                        }
                    },
                };
                // Without its text, it's still found by what else it says.
                let (owner, read) = (says.owner, says.read);
                self.store
                    .index
                    .write(move |tx| keep(tx, owner, id, &read, &cleaned(&text)))
                    .await?;
            }
        }
        self.store
            .db
            .write(move |tx| {
                // One that changed meanwhile stays, to be done again.
                match again {
                    true => tx.execute(
                        "UPDATE mail_words_waiting SET tries = tries + 1
                         WHERE message_id = ?1 AND change = ?2",
                        (id.as_uuid(), change),
                    ),
                    false => tx.execute(
                        "DELETE FROM mail_words_waiting WHERE message_id = ?1 AND change = ?2",
                        (id.as_uuid(), change),
                    ),
                }
            })
            .await
            .map_err(Error::from)?;
        Ok(again)
    }

    async fn text(&self, hash: accordion_core::storage::ContentHash) -> Result<String, String> {
        let contents = self
            .store
            .contents(hash)
            .await
            .map_err(|err| err.to_string())?;
        let text = self.thumbnails.run_command(&[COMMAND], &contents).await?;
        Ok(String::from_utf8_lossy(&text).into_owned())
    }
}

fn forget(tx: &Transaction<'_>, id: MessageId) -> Result<(), Error> {
    let number: Option<i64> = tx
        .query_row(
            "DELETE FROM messages WHERE message = ?1 RETURNING id",
            [id.as_uuid()],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(number) = number {
        tx.execute("DELETE FROM words WHERE rowid = ?1", [number])?;
    }
    Ok(())
}

fn keep(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    read: &Read,
    text: &str,
) -> Result<(), Error> {
    forget(tx, id)?;
    tx.execute(
        "INSERT INTO messages (message, owner) VALUES (?1, ?2)",
        (id.as_uuid(), owner.as_uuid()),
    )?;
    let number = tx.last_insert_rowid();
    let [subject, sender, recipients, files, text] = columns(read, text);
    tx.prepare_cached(
        "INSERT INTO words (rowid, subject, sender, recipients, files, text)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute((number, subject, sender, recipients, files, text))?;
    let mut address = tx.prepare_cached(
        "INSERT INTO addresses (address, sender, id) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
    )?;
    for person in &read.from {
        address.execute((person.address.to_lowercase(), true, number))?;
    }
    for person in read.to.iter().chain(&read.cc).chain(&read.bcc) {
        address.execute((person.address.to_lowercase(), false, number))?;
    }
    Ok(())
}

/// What the index's columns say of a message: its subject, sender,
/// recipients, files' names, and `text`, which is cleaned already. Rules
/// look at the same ([`crate::rules`]), so they find what search finds.
pub(crate) fn columns(read: &Read, text: &str) -> [String; 5] {
    let named = |people: &mut dyn Iterator<Item = &Person>| -> String {
        people
            .map(|one| match &one.name {
                Some(name) => format!("{name} {}", one.address),
                None => one.address.clone(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let files: Vec<&str> = read
        .attachments
        .iter()
        .filter(|file| !file.shown)
        .filter_map(|file| file.name.as_deref())
        .collect();
    [
        cleaned(&read.subject),
        cleaned(&named(&mut read.from.iter())),
        cleaned(&named(&mut read.to.iter().chain(&read.cc).chain(&read.bcc))),
        cleaned(&files.join("\n")),
        text.to_owned(),
    ]
}

/// Opens the index, empty or not.
pub(crate) async fn open(services: &Services) -> Result<Database, accordion_core::texts::Error> {
    services.texts.module_index(OWNER, INDEX_MIGRATIONS).await
}

impl Store {
    /// Marks every message the index lacks, or has and shouldn't, as
    /// waiting. That's all of them when it's new, such as after restoring
    /// a backup.
    async fn compare_words(&self) -> Result<(), Error> {
        fn ids(conn: &rusqlite::Connection, sql: &str) -> Result<BTreeSet<[u8; 16]>, Error> {
            Ok(conn
                .prepare(sql)?
                .query_map([], |row| row.get(0))?
                .collect::<Result<_, _>>()?)
        }
        let has = self
            .index
            .read(|conn| ids(conn, "SELECT message FROM messages"))
            .await?;
        let wanted = self
            .db
            .read(|conn| {
                ids(
                    conn,
                    "SELECT id FROM mail_messages WHERE details IS NOT NULL",
                )
            })
            .await?;
        let behind: Vec<[u8; 16]> = wanted.symmetric_difference(&has).copied().collect();
        for batch in behind.chunks(1000) {
            let batch = batch.to_vec();
            self.db
                .write(move |tx| {
                    let mut wait = tx.prepare(
                        "INSERT INTO mail_words_waiting (message_id) VALUES (?1)
                         ON CONFLICT DO NOTHING",
                    )?;
                    for id in batch {
                        wait.execute([&id[..]])?;
                    }
                    Ok::<_, Error>(())
                })
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_text_people_see() {
        let message = "Content-Type: multipart/alternative; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nYour mail program can't show this.\r\n\
             --b\r\nContent-Type: text/html\r\n\r\n\
             <head><title>Offers</title><style>p{color:red}</style></head>\
             <p>Br<b>ea</b>d</p><p>and<br>butter</p><script>steal()</script>\
             <table><tr><td>Milk</td><td>2</td></tr></table>\r\n--b--\r\n";
        let text = text(message.as_bytes()).unwrap();
        let words: Vec<&str> = text.split_whitespace().collect();
        assert_eq!(words, ["Bread", "and", "butter", "Milk", "2"]);

        let plain = "Content-Type: text/plain; charset=utf-8\r\n\r\nCafé at 3 < 4\r\n";
        assert_eq!(
            super::text(plain.as_bytes()).unwrap().trim(),
            "Café at 3 < 4"
        );
    }

    #[test]
    fn leaves_out_what_cant_be_seen() {
        assert_eq!(
            cleaned("but\u{ad}ter\u{1}now\u{200b}\r\nthen"),
            "butter now \nthen"
        );
        assert!(cleaned(&"é".repeat(MAX_TEXT)).len() <= MAX_TEXT + 1);
    }
}
