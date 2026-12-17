//! The spam filter (decision 44): it learns from what each person marks,
//! on the server, and asks nobody else.
//!
//! The receiver in the sandbox reads a message's words as it arrives
//! ([`words`]), and gives them to the server as numbers, which stay with
//! the message. Each person's filter counts how many of the messages they
//! called spam, and how many good ones, had each word. A new message's
//! words then say how likely it is to be spam, the way SpamBayes and
//! bogofilter work it out (Gary Robinson's method, with Fisher's way of
//! putting the words together).
//!
//! A message is learned as spam when its person marks it so, and as good
//! when they choose **Not spam**, or read it and keep it for a week. The
//! filter only acts once it has learned enough of both, and only moves
//! what it's sure of. Mail from someone the person has written to, that
//! passed the checks of where it came from, is never its to move.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use accordion_core::db::rusqlite::{self, OptionalExtension, Transaction};
use accordion_core::db::{Database, Migration};
use accordion_core::sql_now;
use accordion_module::Stopping;
use accordion_types::{MessageId, UserId};
use mail_parser::{AddressList, Mailbox, MessageParser, PartKind};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::store::{Error, Role, role_id};

pub(crate) const MIGRATION: Migration = Migration {
    version: 10,
    name: "Learn what spam is",
    sql: "
        -- Each person's filter: how many messages it learned of each kind.
        CREATE TABLE mail_spam_filters (
            owner_id BLOB PRIMARY KEY REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            spam INTEGER NOT NULL DEFAULT 0 CHECK (spam >= 0),
            good INTEGER NOT NULL DEFAULT 0 CHECK (good >= 0)
        ) STRICT, WITHOUT ROWID;

        -- How many of those messages had each word, by its number.
        CREATE TABLE mail_spam_words (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            word INTEGER NOT NULL,
            spam INTEGER NOT NULL DEFAULT 0 CHECK (spam >= 0),
            good INTEGER NOT NULL DEFAULT 0 CHECK (good >= 0),
            -- The day it was last learned, counted from 1970, so words seen
            -- once long ago can go.
            day INTEGER NOT NULL,
            PRIMARY KEY (owner_id, word)
        ) STRICT, WITHOUT ROWID;

        -- What each message was learned as, so marking it again changes
        -- what was learned rather than adding to it.
        CREATE TABLE mail_spam_learned (
            message_id BLOB PRIMARY KEY REFERENCES mail_messages (id) ON DELETE CASCADE,
            spam INTEGER NOT NULL CHECK (spam IN (0, 1))
        ) STRICT, WITHOUT ROWID;

        -- A message's words, as numbers, as the receiver read them.
        ALTER TABLE mail_arrivals ADD COLUMN words BLOB;
        -- Whether the filter put it in Spam.
        ALTER TABLE mail_arrivals ADD COLUMN filtered INTEGER NOT NULL DEFAULT 0
            CHECK (filtered IN (0, 1));
        -- The address in its From, in lowercase.
        ALTER TABLE mail_arrivals ADD COLUMN sender TEXT;
        CREATE INDEX mail_arrivals_arrived ON mail_arrivals (arrived_at);
    ",
};

/// The most words kept from one message: its subject and headers first,
/// then its text.
pub(crate) const MAX_WORDS: usize = 500;

/// The most text read for words.
const MAX_TEXT: usize = 100 * 1024;

/// How many messages of each kind the filter learns before it acts.
pub(crate) const READY_SPAM: i64 = 10;
pub(crate) const READY_GOOD: i64 = 20;

/// How sure the filter is before a message goes to Spam. Good mail in Spam
/// is worse than spam in the Inbox.
const SPAM_FROM: f64 = 0.9;

/// How many of a message's words decide, the most telling first.
const DECIDING: usize = 150;

/// Words that say little either way are left out.
const TELLING: f64 = 0.1;

/// Words learned only once go after this many days without being seen.
const FORGET_AFTER: i64 = 180;

/// How often kept messages are learned.
const EVERY: Duration = Duration::from_secs(60 * 60);

// Reading words, in the sandbox.

/// The words for what a message's headers say of how it was sent.
pub(crate) const HEADER_LIST: &str = "list-id";
pub(crate) const HEADER_POST: &str = "list-post";
pub(crate) const HEADER_UNSUBSCRIBE: &str = "list-unsubscribe";
pub(crate) const HEADER_ONE_CLICK: &str = "one-click";
pub(crate) const HEADER_FEEDBACK: &str = "feedback-id";
pub(crate) const HEADER_BULK: &str = "bulk";
pub(crate) const HEADER_AUTO: &str = "auto";
pub(crate) const HEADER_NO_REPLY: &str = "no-reply";

/// The number of one of those words.
pub(crate) fn header_word(word: &str) -> u32 {
    number("h", word)
}

/// A message's words, as numbers: its subject, who it's from, how it was
/// sent, where its links go, its files' kinds, and its text. Each kind has a prefix, so a
/// word in the subject counts apart from the same word in the text.
pub(crate) fn words(contents: &[u8]) -> Vec<u32> {
    let Some(message) = MessageParser::default().parse(contents) else {
        return Vec::new();
    };
    let mut words = Words::default();
    for word in pieces(message.subject().unwrap_or_default()) {
        words.add("s", &word);
    }
    fn first(list: Option<AddressList<'_>>) -> Option<Mailbox<'_>> {
        list.and_then(|list| list.mailboxes().next())
    }
    let from = first(message.from());
    let from_address = from
        .as_ref()
        .and_then(|one| one.address())
        .map(str::to_lowercase);
    if let Some((_, domain)) = from_address
        .as_deref()
        .and_then(|from| from.rsplit_once('@'))
    {
        words.add("f", domain);
    }
    for word in pieces(from.as_ref().and_then(|one| one.name()).unwrap_or_default()) {
        words.add("n", &word);
    }
    if let Some(reply) =
        first(message.reply_to()).and_then(|one| one.address().map(str::to_lowercase))
        && Some(&reply) != from_address.as_ref()
        && let Some((_, domain)) = reply.rsplit_once('@')
    {
        words.add("r", domain);
    }
    // What the headers say of how it was sent, which also tells an inbox
    // tab ([`crate::tabs`]): to a list, in bulk, or by a machine.
    let headers = message.headers();
    let text = |name: &str| {
        headers
            .value(name)
            .and_then(|value| value.as_text().map(|text| text.trim().to_ascii_lowercase()))
    };
    for (name, word) in [
        ("List-Id", HEADER_LIST),
        ("List-Unsubscribe", HEADER_UNSUBSCRIBE),
        ("List-Unsubscribe-Post", HEADER_ONE_CLICK),
        ("Feedback-ID", HEADER_FEEDBACK),
    ] {
        if headers.contains(name) {
            words.add("h", word);
        }
    }
    if headers.contains("List-Post") && text("List-Post").as_deref() != Some("no") {
        words.add("h", HEADER_POST);
    }
    if matches!(
        text("Precedence").as_deref(),
        Some("bulk" | "list" | "junk")
    ) {
        words.add("h", HEADER_BULK);
    }
    if text("Auto-Submitted").is_some_and(|value| value != "no") {
        words.add("h", HEADER_AUTO);
    }
    if let Some((user, _)) = from_address
        .as_deref()
        .and_then(|from| from.rsplit_once('@'))
    {
        let user = user.replace(['-', '_', '.'], "");
        if ["noreply", "donotreply", "notification", "alert", "mailer"]
            .iter()
            .any(|part| user.contains(part))
        {
            words.add("h", HEADER_NO_REPLY);
        }
    }
    let kinds: Vec<bool> = message
        .html_body()
        .chain(message.text_body())
        .map(|part| matches!(part.kind(), PartKind::Html))
        .collect();
    if kinds.contains(&true) && !kinds.contains(&false) {
        words.add("k", "html-only");
    }
    for part in message.attachments() {
        if let Some((_, extension)) = part.attachment_name().unwrap_or_default().rsplit_once('.') {
            words.add("a", &extension.to_lowercase());
        }
    }
    for page in message.html_bodies().chain(message.text_bodies()) {
        for host in link_hosts(&page) {
            words.add("u", &host);
        }
    }
    let mut text = crate::words::text(contents).unwrap_or_default();
    if text.len() > MAX_TEXT {
        let mut end = MAX_TEXT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    for word in pieces(&text) {
        words.add("", &word);
    }
    words.found
}

#[derive(Default)]
struct Words {
    found: Vec<u32>,
    seen: BTreeSet<u32>,
}

impl Words {
    fn add(&mut self, kind: &str, word: &str) {
        if self.found.len() >= MAX_WORDS {
            return;
        }
        let number = number(kind, word);
        if self.seen.insert(number) {
            self.found.push(number);
        }
    }
}

/// A word's number: the start of its SHA-256. Two words with one number
/// are rare enough to change nothing.
fn number(kind: &str, word: &str) -> u32 {
    let mut hash = Sha256::new();
    hash.update(kind.as_bytes());
    hash.update(b":");
    hash.update(word.as_bytes());
    let digest = hash.finalize();
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// The words in `text`, in lowercase. Numbers are one word, whatever they
/// are, and each Chinese, Japanese, or Korean character is a word of its
/// own, since those don't put spaces between words.
fn pieces(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut word = String::new();
    let end = |word: &mut String, found: &mut Vec<String>| {
        let length = word.chars().count();
        if (2..=24).contains(&length) {
            if word.chars().all(|c| c.is_ascii_digit()) {
                found.push("#".to_owned());
            } else {
                found.push(word.to_lowercase());
            }
        }
        word.clear();
    };
    for c in text.chars() {
        if is_ideograph(c) {
            end(&mut word, &mut found);
            found.push(c.to_string());
        } else if c.is_alphanumeric() || (c == '\'' && !word.is_empty()) {
            word.push(c);
        } else {
            end(&mut word, &mut found);
        }
    }
    end(&mut word, &mut found);
    found
}

fn is_ideograph(c: char) -> bool {
    matches!(c as u32,
        0x3040..=0x30ff | 0x3400..=0x4dbf | 0x4e00..=0x9fff | 0xac00..=0xd7af | 0xf900..=0xfaff)
}

/// The last two parts of the name of each site `text` links to, such as
/// `example.com`.
fn link_hosts(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut hosts = Vec::new();
    for (at, _) in lower.match_indices("://") {
        if !lower[..at].ends_with("http") && !lower[..at].ends_with("https") {
            continue;
        }
        let host: String = lower[at + 3..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .collect();
        let parts: Vec<&str> = host.trim_matches('.').split('.').collect();
        if parts.len() >= 2 {
            let host = parts[parts.len() - 2..].join(".");
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        if hosts.len() >= 20 {
            break;
        }
    }
    hosts
}

/// Words as kept in the database: four bytes each.
pub(crate) fn to_blob(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

pub(crate) fn from_blob(blob: &[u8]) -> Vec<u32> {
    blob.as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| u32::from_be_bytes(*chunk))
        .collect()
}

// Deciding.

/// How a person's filter stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Learned {
    pub spam: i64,
    pub good: i64,
}

impl Learned {
    /// Whether it has learned enough to act.
    pub(crate) fn ready(self) -> bool {
        self.spam >= READY_SPAM && self.good >= READY_GOOD
    }
}

fn learned(tx: &rusqlite::Connection, owner: UserId) -> Result<Learned, Error> {
    Ok(tx
        .prepare_cached("SELECT spam, good FROM mail_spam_filters WHERE owner_id = ?1")?
        .query_row([owner.as_uuid()], |row| {
            Ok(Learned {
                spam: row.get(0)?,
                good: row.get(1)?,
            })
        })
        .optional()?
        .unwrap_or_default())
}

/// How likely a message with `words` is to be spam, from 0 to 1, by what
/// `owner`'s filter learned. `None` until it has learned enough.
pub(crate) fn likelihood(
    conn: &rusqlite::Connection,
    owner: UserId,
    words: &[u32],
) -> Result<Option<f64>, Error> {
    let learned = learned(conn, owner)?;
    if !learned.ready() || words.is_empty() {
        return Ok(None);
    }
    let mut counts = conn.prepare_cached(
        "SELECT spam, good FROM mail_spam_words WHERE owner_id = ?1 AND word = ?2",
    )?;
    let mut telling = Vec::new();
    for word in words {
        let found: Option<(i64, i64)> = counts
            .query_row((owner.as_uuid(), i64::from(*word)), |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        if let Some((spam, good)) = found {
            let probability = word_probability(spam, good, learned);
            if (probability - 0.5).abs() >= TELLING {
                telling.push(probability);
            }
        }
    }
    Ok(Some(combined(telling)))
}

/// How likely a message with a word is spam, by Robinson's method: what
/// the counts say, pulled toward a half when there are few of them.
fn word_probability(spam: i64, good: i64, learned: Learned) -> f64 {
    let spam_share = spam as f64 / learned.spam.max(1) as f64;
    let good_share = good as f64 / learned.good.max(1) as f64;
    let seen = (spam + good) as f64;
    let p = if spam_share + good_share == 0.0 {
        0.5
    } else {
        spam_share / (spam_share + good_share)
    };
    // How much the guess of a half counts, as if seen this many times.
    const STRENGTH: f64 = 0.45;
    let f = (STRENGTH * 0.5 + seen * p) / (STRENGTH + seen);
    f.clamp(0.0001, 0.9999)
}

/// The words' probabilities put together, by Fisher's method: 1 is spam, 0
/// good, and a half unsure.
fn combined(mut probabilities: Vec<f64>) -> f64 {
    if probabilities.is_empty() {
        return 0.5;
    }
    probabilities.sort_by(|a, b| (b - 0.5).abs().total_cmp(&(a - 0.5).abs()));
    probabilities.truncate(DECIDING);
    let n = probabilities.len();
    let spam_sum: f64 = probabilities.iter().map(|p| (1.0 - p).ln()).sum();
    let good_sum: f64 = probabilities.iter().map(|p| p.ln()).sum();
    let spam = 1.0 - chi_square(-2.0 * spam_sum, 2 * n);
    let good = 1.0 - chi_square(-2.0 * good_sum, 2 * n);
    (1.0 + spam - good) / 2.0
}

/// The chance of a chi-square value at least `x` with `freedom` (even)
/// degrees of freedom.
fn chi_square(x: f64, freedom: usize) -> f64 {
    let m = x / 2.0;
    let mut term = (-m).exp();
    let mut sum = term;
    for i in 1..freedom / 2 {
        term *= m / i as f64;
        sum += term;
    }
    sum.min(1.0)
}

/// Whether a message with `words` from `sender` goes to `owner`'s Spam.
/// Mail from someone they've written to, that passed the checks, never
/// does.
pub(crate) fn is_spam(
    tx: &Transaction<'_>,
    owner: UserId,
    sender: Option<&str>,
    passed: bool,
    words: &[u32],
) -> Result<bool, Error> {
    if passed
        && let Some(sender) = sender
        && tx
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM mail_known WHERE owner_id = ?1 AND address = ?2)",
            )?
            .query_row((owner.as_uuid(), sender), |row| row.get::<_, bool>(0))?
    {
        return Ok(false);
    }
    Ok(likelihood(tx, owner, words)?.is_some_and(|likely| likely >= SPAM_FROM))
}

// Learning.

/// Learns `ids` as spam or good, for `owner`. A message learned the other
/// way before counts this way instead. Only messages from other servers
/// have words to learn; the rest are left as they are.
pub(crate) async fn learn(
    db: &Database,
    owner: UserId,
    ids: Vec<MessageId>,
    spam: bool,
) -> Result<(), Error> {
    if ids.is_empty() {
        return Ok(());
    }
    db.write(move |tx| {
        for id in ids {
            learn_one(tx, owner, id, Some(spam))?;
        }
        Ok::<_, Error>(())
    })
    .await
}

/// Forgets what `ids` were learned as, where that no longer matches where
/// they are: one learned as spam that's out of Spam, or as good that's in
/// it. Undoing a mark does this.
pub(crate) async fn settle(db: &Database, owner: UserId, ids: Vec<MessageId>) -> Result<(), Error> {
    if ids.is_empty() {
        return Ok(());
    }
    db.write(move |tx| {
        let spam_box = role_id(tx, owner, Role::Spam)?;
        for id in ids {
            let learned: Option<bool> = tx
                .prepare_cached(
                    "SELECT l.spam FROM mail_spam_learned l
                     JOIN mail_messages m ON m.id = l.message_id
                     WHERE l.message_id = ?1 AND m.owner_id = ?2",
                )?
                .query_row((id.as_uuid(), owner.as_uuid()), |row| row.get(0))
                .optional()?;
            let Some(learned) = learned else { continue };
            let in_spam: bool = tx
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM mail_placements
                                    WHERE message_id = ?1 AND mailbox_id = ?2)",
                )?
                .query_row((id.as_uuid(), spam_box.as_uuid()), |row| row.get(0))?;
            if learned != in_spam {
                learn_one(tx, owner, id, None)?;
            }
        }
        Ok::<_, Error>(())
    })
    .await
}

/// Learns one message as spam, as good, or as neither, taking back what it
/// was learned as before.
fn learn_one(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    spam: Option<bool>,
) -> Result<(), Error> {
    let words: Option<Vec<u8>> = tx
        .prepare_cached(
            "SELECT a.words FROM mail_arrivals a JOIN mail_messages m ON m.id = a.message_id
             WHERE a.message_id = ?1 AND m.owner_id = ?2",
        )?
        .query_row((id.as_uuid(), owner.as_uuid()), |row| row.get(0))
        .optional()?
        .flatten();
    let Some(words) = words.map(|blob| from_blob(&blob)) else {
        return Ok(());
    };
    let before: Option<bool> = tx
        .prepare_cached("SELECT spam FROM mail_spam_learned WHERE message_id = ?1")?
        .query_row([id.as_uuid()], |row| row.get(0))
        .optional()?;
    if before == spam {
        return Ok(());
    }
    tx.prepare_cached("INSERT OR IGNORE INTO mail_spam_filters (owner_id) VALUES (?1)")?
        .execute([owner.as_uuid()])?;
    if let Some(before) = before {
        count(tx, owner, &words, before, -1)?;
        tx.prepare_cached("DELETE FROM mail_spam_learned WHERE message_id = ?1")?
            .execute([id.as_uuid()])?;
    }
    if let Some(spam) = spam {
        count(tx, owner, &words, spam, 1)?;
        tx.prepare_cached("INSERT INTO mail_spam_learned (message_id, spam) VALUES (?1, ?2)")?
            .execute((id.as_uuid(), spam))?;
    }
    Ok(())
}

/// Adds `by` to the counts of `words` and of messages, as spam or good.
fn count(
    tx: &Transaction<'_>,
    owner: UserId,
    words: &[u32],
    spam: bool,
    by: i64,
) -> Result<(), Error> {
    let column = if spam { "spam" } else { "good" };
    tx.prepare_cached(&format!(
        "UPDATE mail_spam_filters SET {column} = max(0, {column} + ?2) WHERE owner_id = ?1"
    ))?
    .execute((owner.as_uuid(), by))?;
    let mut add = tx.prepare_cached(&format!(
        "INSERT INTO mail_spam_words (owner_id, word, {column}, day)
         VALUES (?1, ?2, max(0, ?3), CAST(unixepoch() / 86400 AS INTEGER))
         ON CONFLICT (owner_id, word) DO UPDATE SET
             {column} = max(0, {column} + ?3),
             day = CAST(unixepoch() / 86400 AS INTEGER)"
    ))?;
    for word in words {
        add.execute((owner.as_uuid(), i64::from(*word), by))?;
    }
    if by < 0 {
        tx.prepare_cached(
            "DELETE FROM mail_spam_words WHERE owner_id = ?1 AND spam = 0 AND good = 0",
        )?
        .execute([owner.as_uuid()])?;
    }
    Ok(())
}

/// How `owner`'s filter stands.
pub(crate) async fn standing(db: &Database, owner: UserId) -> Result<Learned, Error> {
    db.read(move |conn| learned(conn, owner)).await
}

/// Forgets everything `owner`'s filter learned, to start again.
pub(crate) async fn forget(db: &Database, owner: UserId) -> Result<(), Error> {
    db.write(move |tx| {
        tx.prepare_cached("DELETE FROM mail_spam_words WHERE owner_id = ?1")?
            .execute([owner.as_uuid()])?;
        tx.prepare_cached("DELETE FROM mail_spam_filters WHERE owner_id = ?1")?
            .execute([owner.as_uuid()])?;
        tx.prepare_cached(
            "DELETE FROM mail_spam_learned
             WHERE message_id IN (SELECT id FROM mail_messages WHERE owner_id = ?1)",
        )?
        .execute([owner.as_uuid()])?;
        Ok::<_, Error>(())
    })
    .await
}

/// Which of these messages the filter put in Spam.
pub(crate) async fn filtered(
    db: &Database,
    ids: Vec<MessageId>,
) -> Result<std::collections::HashSet<MessageId>, Error> {
    db.read(move |conn| {
        let mut found = std::collections::HashSet::new();
        let mut query = conn
            .prepare_cached("SELECT 1 FROM mail_arrivals WHERE message_id = ?1 AND filtered = 1")?;
        for id in ids {
            if query.exists([id.as_uuid()])? {
                found.insert(id);
            }
        }
        Ok::<_, Error>(found)
    })
    .await
}

/// Learns messages people read and kept for a week as good, and as in the
/// inbox tab they were sorted into, and forgets words seen once long ago.
pub(crate) struct Learner {
    db: Database,
}

impl Learner {
    pub(crate) fn new(db: Database) -> Self {
        Self { db }
    }

    pub(crate) async fn run(self, stopping: Stopping) {
        let mut stopping = std::pin::pin!(stopping.wait());
        loop {
            if let Err(err) = self.once().await {
                tracing::warn!(%err, "couldn't learn from kept mail");
            }
            tokio::select! {
                () = tokio::time::sleep(EVERY) => {}
                () = &mut stopping => return,
            }
        }
    }

    /// Learns what's been kept, and tidies. Returns how many were learned.
    pub(crate) async fn once(&self) -> Result<usize, Error> {
        let kept: Vec<(UserId, MessageId)> = self
            .db
            .read(|conn| {
                let mut query = conn.prepare_cached(concat!(
                    "SELECT m.owner_id, m.id FROM mail_arrivals a
                     JOIN mail_messages m ON m.id = a.message_id
                     WHERE a.arrived_at <= ",
                    // Kept, read, for a week. Older ones were kept before
                    // anyone could tell.
                    sql_now!("-7 days"),
                    " AND a.arrived_at > ",
                    sql_now!("-30 days"),
                    " AND a.words IS NOT NULL AND m.seen = 1
                     AND NOT EXISTS (SELECT 1 FROM mail_spam_learned l WHERE l.message_id = m.id)
                     AND NOT EXISTS (
                         SELECT 1 FROM mail_placements x
                         JOIN mail_mailboxes b ON b.id = x.mailbox_id
                         WHERE x.message_id = m.id AND b.role IN ('spam', 'trash'))
                     LIMIT 1000"
                ))?;
                let rows = query
                    .query_map([], |row| {
                        Ok((
                            UserId::from_uuid(row.get(0)?),
                            MessageId::from_uuid(row.get(1)?),
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok::<_, Error>(rows)
            })
            .await?;
        let mut by_owner: HashMap<UserId, Vec<MessageId>> = HashMap::new();
        for (owner, id) in &kept {
            by_owner.entry(*owner).or_default().push(*id);
        }
        for (owner, ids) in by_owner {
            learn(&self.db, owner, ids.clone(), false).await?;
            // Kept where it was sorted, it's in the right tab too.
            crate::tabs::learn_kept(&self.db, owner, ids).await?;
        }
        self.db
            .write(move |tx| {
                tx.prepare_cached(
                    "DELETE FROM mail_spam_words
                     WHERE spam + good <= 1 AND day < CAST(unixepoch() / 86400 AS INTEGER) - ?1",
                )?
                .execute([FORGET_AFTER])?;
                Ok::<_, Error>(())
            })
            .await?;
        Ok(kept.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_words_from_where_they_tell_most() {
        let message = b"From: \"Prize Desk\" <win@prizes.example>\r\n\
            Reply-To: claims@elsewhere.example\r\n\
            Subject: You WON 1000000 dollars\r\n\
            Content-Type: text/html\r\n\r\n\
            <p>Claim your prize at <a href='https://www.Prizes.example/claim'>our site</a>. \
            \xe4\xbb\x8a\xe5\xa4\xa9 don't wait</p>";
        let found = words(message);
        for (kind, word) in [
            ("s", "won"),
            ("s", "#"),
            ("f", "prizes.example"),
            ("n", "prize"),
            ("r", "elsewhere.example"),
            ("k", "html-only"),
            ("u", "prizes.example"),
            ("", "claim"),
            ("", "don't"),
            ("", "今"),
            ("", "天"),
        ] {
            assert!(found.contains(&number(kind, word)), "{kind}:{word}");
        }
        // The subject's words count apart from the text's, and nothing is
        // there twice.
        assert!(!found.contains(&number("", "won")));
        assert_eq!(found.len(), found.iter().collect::<BTreeSet<_>>().len());
        // A message too long to keep every word keeps the first ones.
        let long = format!(
            "Subject: Hello\r\n\r\n{}",
            (0..2000).map(|n| format!("w{n}x ")).collect::<String>()
        );
        let found = words(long.as_bytes());
        assert_eq!(found.len(), MAX_WORDS);
        assert_eq!(found[0], number("s", "hello"));
        assert_eq!(from_blob(&to_blob(&found)), found);
    }

    #[test]
    fn weighs_words_as_robinson_and_fisher_do() {
        let learned = Learned { spam: 50, good: 50 };
        // Seen only in spam, many times: close to 1. Once: less sure.
        assert!(word_probability(40, 0, learned) > 0.98);
        let once = word_probability(1, 0, learned);
        assert!((0.8..0.9).contains(&once), "{once}");
        // As often in both: a half.
        assert!((word_probability(10, 10, learned) - 0.5).abs() < 1e-9);
        assert!(combined(vec![0.99, 0.98, 0.97]) > 0.95);
        assert!(combined(vec![0.01, 0.02, 0.03]) < 0.05);
        // Words pulling both ways leave it unsure, which isn't spam.
        let torn = combined(vec![0.99, 0.01, 0.98, 0.02]);
        assert!((0.3..0.7).contains(&torn), "{torn}");
        assert_eq!(combined(Vec::new()), 0.5);
        assert!((chi_square(0.0, 4) - 1.0).abs() < 1e-12);
    }
}
