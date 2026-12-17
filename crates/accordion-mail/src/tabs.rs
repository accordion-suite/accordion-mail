//! Inbox tabs (decision 44, step 4): Primary, Promotions, Social, Updates,
//! and Forums, as in Gmail.
//!
//! Each message from another server is sorted as it arrives, in this order:
//!
//! 1. A sender the person chose a tab for goes there.
//! 2. Someone they've written to, whose mail passed the checks of where it
//!    came from, stays in Primary.
//! 3. Each person's own sorter, which learns from Gmail's categories when
//!    their mail comes over, from every conversation they move to another
//!    tab, and from mail they read and keep for a week where it was sorted,
//!    decides once it has learned enough and is sure.
//! 4. Otherwise what the headers say of how it was sent: to a discussion
//!    list is Forums, from a social network Social, marketing that can be
//!    left in one click Promotions, and other bulk or machine-sent mail
//!    Updates.
//!
//! The sorter is naive Bayes over the same words the spam filter reads,
//! the first of them only, kept on the server like the spam filter's.
//!
//! A message keeps its tab in `mail_messages.category`, `NULL` for
//! Primary. A tab the person turned off shows in Primary, so turning it on
//! again finds its mail where it was. A conversation is in the tab of its
//! newest message in the Inbox.

use std::collections::BTreeMap;

use accordion_core::db::rusqlite::{Connection, OptionalExtension, Transaction};
use accordion_core::db::{Database, Migration};
use accordion_types::{MessageId, UserId};
use serde::{Deserialize, Serialize};

use crate::spam::{self, header_word};
use crate::store::Error;

pub(crate) const MIGRATION: Migration = Migration {
    version: 16,
    name: "Sort the Inbox into tabs",
    sql: "
        -- Which tabs each person's Inbox shows besides Primary, such as
        -- 'promotions,social', or '' with tabs off. No row: all of them.
        CREATE TABLE mail_tabs (
            owner_id BLOB PRIMARY KEY REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            shown TEXT NOT NULL
        ) STRICT, WITHOUT ROWID;

        -- Senders whose mail always goes to one tab.
        CREATE TABLE mail_tab_senders (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            -- In lowercase.
            address TEXT NOT NULL,
            tab TEXT NOT NULL
                CHECK (tab IN ('primary', 'promotions', 'social', 'updates', 'forums')),
            PRIMARY KEY (owner_id, address)
        ) STRICT, WITHOUT ROWID;

        -- What each person's sorter learned: how many messages of each tab,
        CREATE TABLE mail_tab_counts (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            tab TEXT NOT NULL,
            messages INTEGER NOT NULL CHECK (messages >= 0),
            PRIMARY KEY (owner_id, tab)
        ) STRICT, WITHOUT ROWID;

        -- and how many of those had each word, by its number.
        CREATE TABLE mail_tab_words (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            word INTEGER NOT NULL,
            tab TEXT NOT NULL,
            messages INTEGER NOT NULL CHECK (messages >= 0),
            PRIMARY KEY (owner_id, word, tab)
        ) STRICT, WITHOUT ROWID;

        -- What each message was learned as, with the words it was learned
        -- with, so moving it again changes what was learned.
        CREATE TABLE mail_tab_learned (
            message_id BLOB PRIMARY KEY REFERENCES mail_messages (id) ON DELETE CASCADE,
            tab TEXT NOT NULL,
            words BLOB NOT NULL
        ) STRICT, WITHOUT ROWID;
    ",
};

/// How many of a message's words the sorter reads: its subject, sender,
/// headers, and links come first, and say the most about a tab.
pub(crate) const WORDS: usize = 150;

/// How many messages of one tab a Gmail import teaches, at most.
pub(crate) const IMPORT_TEACHES: i64 = 2000;

/// How many messages the sorter learns, of Primary and of another tab,
/// before it decides, and how many of a tab before it picks that tab.
const READY_PRIMARY: i64 = 10;
const READY_TAB: i64 = 5;

/// How sure the sorter is before it decides. Otherwise the headers do.
const SURE: f64 = 0.8;

/// Sites whose mail is Social: social networks, as Gmail counts them.
const SOCIAL: &[&str] = &[
    "facebookmail.com",
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "x.com",
    "twitter.com",
    "pinterest.com",
    "tiktok.com",
    "snapchat.com",
    "nextdoor.com",
    "tumblr.com",
    "bsky.app",
    "mastodon.social",
    "threads.net",
];

/// An inbox tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tab {
    Primary,
    Promotions,
    Social,
    Updates,
    Forums,
}

impl Tab {
    pub const ALL: [Tab; 5] = [
        Tab::Primary,
        Tab::Promotions,
        Tab::Social,
        Tab::Updates,
        Tab::Forums,
    ];

    /// The tabs a person can turn on and off.
    pub const OTHERS: [Tab; 4] = [Tab::Promotions, Tab::Social, Tab::Updates, Tab::Forums];

    pub fn as_str(self) -> &'static str {
        match self {
            Tab::Primary => "primary",
            Tab::Promotions => "promotions",
            Tab::Social => "social",
            Tab::Updates => "updates",
            Tab::Forums => "forums",
        }
    }

    pub fn parse(name: &str) -> Option<Tab> {
        Tab::ALL.into_iter().find(|tab| tab.as_str() == name)
    }

    /// What `mail_messages.category` keeps for it.
    pub(crate) fn category(self) -> Option<&'static str> {
        (self != Tab::Primary).then(|| self.as_str())
    }

    pub(crate) fn of_category(category: Option<&str>) -> Tab {
        category.and_then(Tab::parse).unwrap_or(Tab::Primary)
    }
}

/// The tabs `owner`'s Inbox shows besides Primary, in order. None means
/// tabs are off.
pub(crate) fn shown(conn: &Connection, owner: UserId) -> Result<Vec<Tab>, Error> {
    let shown: Option<String> = conn
        .prepare_cached("SELECT shown FROM mail_tabs WHERE owner_id = ?1")?
        .query_row([owner.as_uuid()], |row| row.get(0))
        .optional()?;
    Ok(match shown {
        None => Tab::OTHERS.to_vec(),
        Some(shown) => {
            let names: Vec<&str> = shown.split(',').collect();
            Tab::OTHERS
                .into_iter()
                .filter(|tab| names.contains(&tab.as_str()))
                .collect()
        }
    })
}

/// The tab a message with `category` shows in, with these tabs shown.
pub(crate) fn showing(category: Option<&str>, shown: &[Tab]) -> Tab {
    match Tab::of_category(category) {
        tab if shown.contains(&tab) => tab,
        _ => Tab::Primary,
    }
}

/// The categories whose mail shows in `tab`, for a list query: as
/// `,promotions,`, or for Primary also every tab that's off.
pub(crate) fn listed_in(tab: Tab, shown: &[Tab]) -> String {
    let mut names = vec![tab.as_str()];
    if tab == Tab::Primary {
        names.extend(
            Tab::OTHERS
                .iter()
                .filter(|other| !shown.contains(other))
                .map(|other| other.as_str()),
        );
    }
    format!(",{},", names.join(","))
}

/// How many conversations in `owner`'s Inbox have unread mail, by the tab
/// they show in.
pub(crate) fn unread(conn: &Connection, owner: UserId) -> Result<BTreeMap<Tab, u64>, Error> {
    let shown = shown(conn, owner)?;
    let mut counts = BTreeMap::new();
    let mut query = conn.prepare_cached(
        "SELECT m.category, count(DISTINCT m.thread_id) FROM mail_messages m
         WHERE m.owner_id = ?1 AND m.seen = 0
           AND EXISTS (SELECT 1 FROM mail_placements p JOIN mail_mailboxes b ON b.id = p.mailbox_id
                       WHERE p.message_id = m.id AND b.role = 'inbox')
         GROUP BY m.category",
    )?;
    let rows = query.query_map([owner.as_uuid()], |row| {
        Ok((row.get::<_, Option<String>>(0)?, row.get::<_, i64>(1)?))
    })?;
    for row in rows {
        let (category, count) = row?;
        *counts
            .entry(showing(category.as_deref(), &shown))
            .or_default() += count.unsigned_abs();
    }
    Ok(counts)
}

/// Sets which tabs `owner`'s Inbox shows besides Primary.
pub(crate) async fn set_shown(db: &Database, owner: UserId, tabs: Vec<Tab>) -> Result<(), Error> {
    let shown: Vec<&str> = Tab::OTHERS
        .iter()
        .filter(|tab| tabs.contains(tab))
        .map(|tab| tab.as_str())
        .collect();
    let shown = shown.join(",");
    db.write(move |tx| {
        crate::store::ensure_account(tx, owner)?;
        tx.prepare_cached(
            "INSERT INTO mail_tabs (owner_id, shown) VALUES (?1, ?2)
             ON CONFLICT (owner_id) DO UPDATE SET shown = excluded.shown",
        )?
        .execute((owner.as_uuid(), &shown))?;
        Ok::<_, Error>(())
    })
    .await
}

/// Gives a message its tab.
pub(crate) fn set(tx: &Transaction<'_>, id: MessageId, tab: Tab) -> Result<(), Error> {
    tx.prepare_cached("UPDATE mail_messages SET category = ?2 WHERE id = ?1")?
        .execute((id.as_uuid(), tab.category()))?;
    Ok(())
}

// Sorting.

/// The tab a message from another server goes to, from `sender` (its From
/// address in lowercase), whether it passed the checks, and its words.
pub(crate) fn sort(
    tx: &Transaction<'_>,
    owner: UserId,
    sender: Option<&str>,
    passed: bool,
    words: &[u32],
) -> Result<Tab, Error> {
    if let Some(sender) = sender {
        let chosen: Option<String> = tx
            .prepare_cached(
                "SELECT tab FROM mail_tab_senders WHERE owner_id = ?1 AND address = ?2",
            )?
            .query_row((owner.as_uuid(), sender), |row| row.get(0))
            .optional()?;
        if let Some(tab) = chosen.as_deref().and_then(Tab::parse) {
            return Ok(tab);
        }
        if passed
            && tx
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM mail_known WHERE owner_id = ?1 AND address = ?2)",
                )?
                .query_row((owner.as_uuid(), sender), |row| row.get::<_, bool>(0))?
        {
            return Ok(Tab::Primary);
        }
    }
    let words = &words[..words.len().min(WORDS)];
    if let Some(tab) = guess(tx, owner, words)? {
        return Ok(tab);
    }
    Ok(hinted(sender, words))
}

/// What the headers say, for a sorter that hasn't learned enough or isn't
/// sure.
pub(crate) fn hinted(sender: Option<&str>, words: &[u32]) -> Tab {
    let has = |word: &str| words.contains(&header_word(word));
    let domain = sender
        .and_then(|sender| sender.rsplit_once('@'))
        .map(|(_, domain)| domain);
    let social = domain.is_some_and(|domain| {
        SOCIAL.iter().any(|site| {
            domain == *site
                || domain
                    .strip_suffix(site)
                    .is_some_and(|rest| rest.ends_with('.'))
        })
    });
    if social {
        Tab::Social
    } else if has(spam::HEADER_POST) {
        Tab::Forums
    } else if has(spam::HEADER_ONE_CLICK)
        || (has(spam::HEADER_UNSUBSCRIBE) && (has(spam::HEADER_BULK) || has(spam::HEADER_FEEDBACK)))
    {
        Tab::Promotions
    } else if has(spam::HEADER_UNSUBSCRIBE)
        || has(spam::HEADER_BULK)
        || has(spam::HEADER_AUTO)
        || has(spam::HEADER_NO_REPLY)
        || has(spam::HEADER_LIST)
    {
        Tab::Updates
    } else {
        Tab::Primary
    }
}

/// How many messages of each tab `owner`'s sorter learned.
pub(crate) fn learned(conn: &Connection, owner: UserId) -> Result<BTreeMap<Tab, i64>, Error> {
    let mut counts = BTreeMap::new();
    let mut query =
        conn.prepare_cached("SELECT tab, messages FROM mail_tab_counts WHERE owner_id = ?1")?;
    for row in query.query_map([owner.as_uuid()], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })? {
        let (tab, messages) = row?;
        if let Some(tab) = Tab::parse(&tab) {
            counts.insert(tab, messages);
        }
    }
    Ok(counts)
}

/// Whether a sorter with these counts decides.
pub(crate) fn ready(counts: &BTreeMap<Tab, i64>) -> bool {
    counts.get(&Tab::Primary).copied().unwrap_or(0) >= READY_PRIMARY
        && Tab::OTHERS
            .iter()
            .any(|tab| counts.get(tab).copied().unwrap_or(0) >= READY_TAB)
}

/// The tab `owner`'s sorter is sure a message with `words` belongs in, by
/// naive Bayes: each tab's share of what it learned, times how often each
/// word was in that tab's messages, smoothed so a word not seen there
/// isn't impossible. Only words it has seen count.
fn guess(conn: &Connection, owner: UserId, words: &[u32]) -> Result<Option<Tab>, Error> {
    let counts = learned(conn, owner)?;
    if !ready(&counts) || words.is_empty() {
        return Ok(None);
    }
    let candidates: Vec<(Tab, i64)> = counts
        .iter()
        .filter(|(tab, messages)| {
            **messages
                >= if **tab == Tab::Primary {
                    READY_PRIMARY
                } else {
                    READY_TAB
                }
        })
        .map(|(tab, messages)| (*tab, *messages))
        .collect();
    let total: i64 = candidates.iter().map(|(_, messages)| messages).sum();
    let mut scores: Vec<f64> = candidates
        .iter()
        .map(|(_, messages)| (*messages as f64 / total as f64).ln())
        .collect();
    let mut query = conn.prepare_cached(
        "SELECT tab, messages FROM mail_tab_words WHERE owner_id = ?1 AND word = ?2",
    )?;
    for word in words {
        let seen: BTreeMap<String, i64> = query
            .query_map((owner.as_uuid(), i64::from(*word)), |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<Result<_, _>>()?;
        if seen.is_empty() {
            continue;
        }
        for ((tab, messages), score) in candidates.iter().zip(&mut scores) {
            let with = seen.get(tab.as_str()).copied().unwrap_or(0);
            *score += ((with as f64 + 1.0) / (*messages as f64 + 2.0)).ln();
        }
    }
    Ok(sure(&candidates, &scores))
}

/// The tab with the best score, if its share of every tab's is at least
/// [`SURE`].
fn sure(candidates: &[(Tab, i64)], scores: &[f64]) -> Option<Tab> {
    let best = scores.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let sum: f64 = scores.iter().map(|score| (score - best).exp()).sum();
    let (at, _) = scores
        .iter()
        .enumerate()
        .max_by(|a, b| a.1.total_cmp(b.1))?;
    // The best one's share is e^0 over the sum.
    (1.0 / sum >= SURE).then(|| candidates[at].0)
}

// Learning.

/// Learns `id` as being in `tab`, or as nothing, taking back what it was
/// learned as before. The words are the ones it was learned with before,
/// or `words`, or the ones it arrived with; a message with none isn't
/// learned.
pub(crate) fn learn_one(
    tx: &Transaction<'_>,
    owner: UserId,
    id: MessageId,
    tab: Option<Tab>,
    words: Option<&[u32]>,
) -> Result<(), Error> {
    let before: Option<(String, Vec<u8>)> = tx
        .prepare_cached("SELECT tab, words FROM mail_tab_learned WHERE message_id = ?1")?
        .query_row([id.as_uuid()], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    let words: Vec<u32> = match (&before, words) {
        (Some((_, blob)), _) => spam::from_blob(blob),
        (None, Some(words)) => words.to_vec(),
        (None, None) => {
            let arrived: Option<Vec<u8>> = tx
                .prepare_cached(
                    "SELECT a.words FROM mail_arrivals a JOIN mail_messages m ON m.id = a.message_id
                     WHERE a.message_id = ?1 AND m.owner_id = ?2",
                )?
                .query_row((id.as_uuid(), owner.as_uuid()), |row| row.get(0))
                .optional()?
                .flatten();
            arrived
                .map(|blob| spam::from_blob(&blob))
                .unwrap_or_default()
        }
    };
    let words = &words[..words.len().min(WORDS)];
    let before_tab = before.as_ref().and_then(|(tab, _)| Tab::parse(tab));
    if before_tab == tab || words.is_empty() {
        return Ok(());
    }
    if let Some(before) = before_tab {
        count(tx, owner, words, before, -1)?;
        tx.prepare_cached("DELETE FROM mail_tab_learned WHERE message_id = ?1")?
            .execute([id.as_uuid()])?;
    }
    if let Some(tab) = tab {
        count(tx, owner, words, tab, 1)?;
        tx.prepare_cached(
            "INSERT INTO mail_tab_learned (message_id, tab, words) VALUES (?1, ?2, ?3)",
        )?
        .execute((id.as_uuid(), tab.as_str(), spam::to_blob(words)))?;
    }
    Ok(())
}

/// How many messages of `tab` the sorter learned, for an import that
/// teaches only so many.
pub(crate) fn learned_of(tx: &Transaction<'_>, owner: UserId, tab: Tab) -> Result<i64, Error> {
    Ok(tx
        .prepare_cached("SELECT messages FROM mail_tab_counts WHERE owner_id = ?1 AND tab = ?2")?
        .query_row((owner.as_uuid(), tab.as_str()), |row| row.get(0))
        .optional()?
        .unwrap_or(0))
}

fn count(
    tx: &Transaction<'_>,
    owner: UserId,
    words: &[u32],
    tab: Tab,
    by: i64,
) -> Result<(), Error> {
    tx.prepare_cached(
        "INSERT INTO mail_tab_counts (owner_id, tab, messages) VALUES (?1, ?2, max(0, ?3))
         ON CONFLICT (owner_id, tab) DO UPDATE SET messages = max(0, messages + ?3)",
    )?
    .execute((owner.as_uuid(), tab.as_str(), by))?;
    let mut add = tx.prepare_cached(
        "INSERT INTO mail_tab_words (owner_id, word, tab, messages) VALUES (?1, ?2, ?3, max(0, ?4))
         ON CONFLICT (owner_id, word, tab) DO UPDATE SET messages = max(0, messages + ?4)",
    )?;
    for word in words {
        add.execute((owner.as_uuid(), i64::from(*word), tab.as_str(), by))?;
    }
    if by < 0 {
        for sql in [
            "DELETE FROM mail_tab_words WHERE owner_id = ?1 AND tab = ?2 AND messages = 0",
            "DELETE FROM mail_tab_counts WHERE owner_id = ?1 AND tab = ?2 AND messages = 0",
        ] {
            tx.prepare_cached(sql)?
                .execute((owner.as_uuid(), tab.as_str()))?;
        }
    }
    Ok(())
}

/// Learns messages the person moved to `tab`.
pub(crate) async fn learn(
    db: &Database,
    owner: UserId,
    ids: Vec<MessageId>,
    tab: Tab,
) -> Result<(), Error> {
    if ids.is_empty() {
        return Ok(());
    }
    db.write(move |tx| {
        for id in ids {
            learn_one(tx, owner, id, Some(tab), None)?;
        }
        Ok::<_, Error>(())
    })
    .await
}

/// Learns messages read and kept for a week as in the tab they're in,
/// unless they were learned already.
pub(crate) async fn learn_kept(
    db: &Database,
    owner: UserId,
    ids: Vec<MessageId>,
) -> Result<(), Error> {
    if ids.is_empty() {
        return Ok(());
    }
    db.write(move |tx| {
        for id in ids {
            let category: Option<Option<String>> = tx
                .prepare_cached(
                    "SELECT m.category FROM mail_messages m
                     WHERE m.id = ?1 AND m.owner_id = ?2
                       AND NOT EXISTS (SELECT 1 FROM mail_tab_learned l WHERE l.message_id = m.id)",
                )?
                .query_row((id.as_uuid(), owner.as_uuid()), |row| row.get(0))
                .optional()?;
            if let Some(category) = category {
                let tab = Tab::of_category(category.as_deref());
                learn_one(tx, owner, id, Some(tab), None)?;
            }
        }
        Ok::<_, Error>(())
    })
    .await
}

/// Forgets what `ids` were learned as, where they're no longer in that
/// tab, as after undoing a move.
pub(crate) async fn settle(db: &Database, owner: UserId, ids: Vec<MessageId>) -> Result<(), Error> {
    if ids.is_empty() {
        return Ok(());
    }
    db.write(move |tx| {
        for id in ids {
            let found: Option<(String, Option<String>)> = tx
                .prepare_cached(
                    "SELECT l.tab, m.category FROM mail_tab_learned l
                     JOIN mail_messages m ON m.id = l.message_id
                     WHERE l.message_id = ?1 AND m.owner_id = ?2",
                )?
                .query_row((id.as_uuid(), owner.as_uuid()), |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .optional()?;
            if let Some((learned, category)) = found
                && Tab::parse(&learned) != Some(Tab::of_category(category.as_deref()))
            {
                learn_one(tx, owner, id, None, None)?;
            }
        }
        Ok::<_, Error>(())
    })
    .await
}

/// Forgets everything `owner`'s sorter learned, to start again.
pub(crate) async fn forget(db: &Database, owner: UserId) -> Result<(), Error> {
    db.write(move |tx| {
        for sql in [
            "DELETE FROM mail_tab_words WHERE owner_id = ?1",
            "DELETE FROM mail_tab_counts WHERE owner_id = ?1",
            "DELETE FROM mail_tab_learned
             WHERE message_id IN (SELECT id FROM mail_messages WHERE owner_id = ?1)",
        ] {
            tx.prepare_cached(sql)?.execute([owner.as_uuid()])?;
        }
        Ok::<_, Error>(())
    })
    .await
}

// Senders.

/// A sender whose mail always goes to one tab.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Sender {
    pub address: String,
    pub tab: Tab,
}

pub(crate) async fn senders(db: &Database, owner: UserId) -> Result<Vec<Sender>, Error> {
    db.read(move |conn| {
        let mut query = conn.prepare_cached(
            "SELECT address, tab FROM mail_tab_senders WHERE owner_id = ?1 ORDER BY address",
        )?;
        let rows = query.query_map([owner.as_uuid()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut found = Vec::new();
        for row in rows {
            let (address, tab) = row?;
            if let Some(tab) = Tab::parse(&tab) {
                found.push(Sender { address, tab });
            }
        }
        Ok::<_, Error>(found)
    })
    .await
}

/// The most senders one person can choose a tab for.
pub(crate) const MAX_SENDERS: i64 = 1000;

/// Sends mail from `address` to `tab` from now on. Returns false when the
/// person already chose for [`MAX_SENDERS`] others.
pub(crate) async fn set_sender(
    db: &Database,
    owner: UserId,
    address: String,
    tab: Tab,
) -> Result<bool, Error> {
    let address = address.trim().to_lowercase();
    db.write(move |tx| {
        crate::store::ensure_account(tx, owner)?;
        let (count, there): (i64, bool) = tx.query_row(
            "SELECT count(*), coalesce(max(address = ?2), 0) FROM mail_tab_senders
             WHERE owner_id = ?1",
            (owner.as_uuid(), &address),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if !there && count >= MAX_SENDERS {
            return Ok(false);
        }
        tx.prepare_cached(
            "INSERT INTO mail_tab_senders (owner_id, address, tab) VALUES (?1, ?2, ?3)
             ON CONFLICT (owner_id, address) DO UPDATE SET tab = excluded.tab",
        )?
        .execute((owner.as_uuid(), &address, tab.as_str()))?;
        Ok::<_, Error>(true)
    })
    .await
}

pub(crate) async fn remove_sender(
    db: &Database,
    owner: UserId,
    address: String,
) -> Result<(), Error> {
    let address = address.trim().to_lowercase();
    db.write(move |tx| {
        tx.prepare_cached("DELETE FROM mail_tab_senders WHERE owner_id = ?1 AND address = ?2")?
            .execute((owner.as_uuid(), &address))?;
        Ok::<_, Error>(())
    })
    .await
}

/// Whether a message in `tab` rings the bell: only Primary's do while
/// there are tabs, as in Gmail.
pub(crate) fn rings(conn: &Connection, owner: UserId, tab: Tab) -> Result<bool, Error> {
    Ok(showing(tab.category(), &shown(conn, owner)?) == Tab::Primary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(name: &str) -> u32 {
        header_word(name)
    }

    #[test]
    fn headers_hint_a_tab_until_the_sorter_knows() {
        let none: &[u32] = &[];
        assert_eq!(hinted(Some("lee@example.com"), none), Tab::Primary);
        assert_eq!(hinted(None, none), Tab::Primary);
        assert_eq!(
            hinted(
                Some("notification@facebookmail.com"),
                &[word(spam::HEADER_UNSUBSCRIBE)]
            ),
            Tab::Social
        );
        assert_eq!(hinted(Some("news@e.linkedin.com"), none), Tab::Social);
        // A name that only ends like one isn't it.
        assert_eq!(hinted(Some("sam@notx.com"), none), Tab::Primary);
        assert_eq!(
            hinted(
                Some("list@lists.example"),
                &[word(spam::HEADER_LIST), word(spam::HEADER_POST)]
            ),
            Tab::Forums
        );
        assert_eq!(
            hinted(Some("deals@shop.example"), &[word(spam::HEADER_ONE_CLICK)]),
            Tab::Promotions
        );
        assert_eq!(
            hinted(
                Some("deals@shop.example"),
                &[word(spam::HEADER_UNSUBSCRIBE), word(spam::HEADER_FEEDBACK)]
            ),
            Tab::Promotions
        );
        assert_eq!(
            hinted(
                Some("receipts@shop.example"),
                &[word(spam::HEADER_NO_REPLY)]
            ),
            Tab::Updates
        );
        assert_eq!(
            hinted(Some("alerts@bank.example"), &[word(spam::HEADER_AUTO)]),
            Tab::Updates
        );
    }

    #[test]
    fn the_sorter_decides_only_when_sure() {
        let candidates = [(Tab::Primary, 10), (Tab::Promotions, 10)];
        assert_eq!(sure(&candidates, &[-1.0, -10.0]), Some(Tab::Primary));
        assert_eq!(sure(&candidates, &[-10.0, -1.0]), Some(Tab::Promotions));
        // Close: not sure enough.
        assert_eq!(sure(&candidates, &[-1.0, -1.5]), None);
        let mut counts = BTreeMap::from([(Tab::Primary, 10)]);
        assert!(!ready(&counts));
        counts.insert(Tab::Updates, 4);
        assert!(!ready(&counts));
        counts.insert(Tab::Updates, 5);
        assert!(ready(&counts));
    }

    #[test]
    fn primary_lists_the_tabs_that_are_off() {
        let shown = [Tab::Promotions, Tab::Social];
        assert_eq!(listed_in(Tab::Primary, &shown), ",primary,updates,forums,");
        assert_eq!(listed_in(Tab::Social, &shown), ",social,");
        assert_eq!(showing(Some("forums"), &shown), Tab::Primary);
        assert_eq!(showing(Some("social"), &shown), Tab::Social);
        assert_eq!(showing(None, &shown), Tab::Primary);
    }
}
