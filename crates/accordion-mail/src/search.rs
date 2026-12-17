//! Finding conversations, by words and by what their messages are.
//!
//! A conversation is found when one of its messages has everything asked
//! for, and it's listed where the newest one that does is. Which messages
//! have the words comes from the index ([`crate::words`]), and the rest
//! from the main database, where the list is walked from its newest
//! message. So a page reads no further than it shows, however many
//! messages have a common word. When few have the words, those are looked
//! up instead, rather than walking past all the rest.

use std::collections::{BTreeMap, HashSet};

use accordion_core::db::rusqlite::types::Value;
use accordion_core::db::rusqlite::{self, params_from_iter};
use accordion_core::texts::{Piece, Words, pieces, snippet_sql};
use accordion_types::{MessageId, ThreadId, UserId};

use crate::conversations::{Conversation, Place, View, messages_of, shows_removed};
use crate::store::{Error, Store};
use crate::words::{FILES_COLUMN, TEXT_COLUMN};

/// What to find. Without any of it, everything is.
#[derive(Clone, Debug, Default)]
pub struct Wanted {
    /// Words anywhere in a message: its subject, people, text, or files'
    /// names.
    pub words: Words,
    pub from: Option<Who>,
    pub to: Option<Who>,
    pub unread: bool,
    pub starred: bool,
    /// Only with files attached.
    pub files: bool,
    /// When it arrived, as the database writes times: from `since`, and
    /// before `until`.
    pub since: Option<String>,
    pub until: Option<String>,
}

/// Someone to find messages from or to.
#[derive(Clone, Debug)]
pub enum Who {
    /// Any of these addresses, in lowercase: one person's.
    At(Vec<String>),
    /// Words in their name or address.
    Named(Words),
}

/// A conversation that was found.
#[derive(Clone, Debug)]
pub struct Found {
    pub conversation: Conversation,
    /// Its newest message that has what was asked for.
    pub message: MessageId,
    /// A line of that message around where the words matched, unless
    /// that's in what the list shows anyway.
    pub line: Option<Vec<Piece>>,
}

impl Wanted {
    pub fn is_empty(&self) -> bool {
        !self.needs_index()
            && !(self.unread || self.starred || self.files)
            && self.since.is_none()
            && self.until.is_none()
    }

    fn needs_index(&self) -> bool {
        !self.words.is_empty() || self.from.is_some() || self.to.is_some()
    }

    /// The whole of what's asked of the index's words, as an FTS5 query.
    fn query(&self) -> Option<String> {
        let mut parts = Vec::new();
        if !self.words.is_empty() {
            parts.push(format!("({})", self.words.query()));
        }
        for (column, who) in [("sender", &self.from), ("recipients", &self.to)] {
            if let Some(Who::Named(words)) = who {
                parts.push(format!("({column} : ({}))", words.query()));
            }
        }
        (!parts.is_empty()).then(|| parts.join(" AND "))
    }
}

impl Store {
    /// Up to `limit` of the conversations in one of `owner`'s lists that
    /// have what's `wanted`, newest first, after `after`. Returns where the
    /// rest start, if there's more.
    pub async fn find(
        &self,
        owner: UserId,
        view: View,
        wanted: Wanted,
        after: Option<Place>,
        limit: usize,
    ) -> Result<(Vec<Found>, Option<Place>), Error> {
        let matched = match wanted.needs_index() {
            true => Some(self.with_words(owner, &wanted).await?),
            false => None,
        };
        let (words, next, mut found) = {
            let words = wanted.words.clone();
            let (found, next) = self
                .db
                .read(move |conn| walk(conn, owner, view, &wanted, matched, after, limit))
                .await?;
            (words, next, found)
        };
        if !words.is_empty() {
            let mut lines = self
                .lines(&words, found.iter().map(|one| one.message).collect())
                .await?;
            for one in &mut found {
                one.line = lines.remove(&one.message);
            }
        }
        Ok((found, next))
    }

    /// `owner`'s messages that have the words and people that are wanted.
    async fn with_words(
        &self,
        owner: UserId,
        wanted: &Wanted,
    ) -> Result<HashSet<MessageId>, Error> {
        let mut sql = "SELECT m.message FROM messages m WHERE m.owner = ?".to_owned();
        let mut values: Vec<Value> = vec![bytes(owner.as_uuid().as_bytes())];
        if let Some(query) = wanted.query() {
            sql.push_str(" AND m.id IN (SELECT rowid FROM words WHERE words MATCH ?)");
            values.push(query.into());
        }
        for (sender, who) in [(1, &wanted.from), (0, &wanted.to)] {
            if let Some(Who::At(addresses)) = who {
                let marks = vec!["?"; addresses.len()].join(", ");
                sql.push_str(&format!(
                    " AND m.id IN (SELECT id FROM addresses
                                   WHERE address IN ({marks}) AND sender = {sender})"
                ));
                values.extend(addresses.iter().map(|one| one.clone().into()));
            }
        }
        self.index
            .read(move |conn| {
                conn.prepare(&sql)?
                    .query_map(params_from_iter(values), |row| {
                        Ok(MessageId::from_uuid(row.get(0)?))
                    })?
                    .collect::<Result<_, _>>()
                    .map_err(Error::from)
            })
            .await
    }

    /// A line of each of `messages` around where `words` matched, if
    /// that's in its text or a file's name.
    async fn lines(
        &self,
        words: &Words,
        messages: Vec<MessageId>,
    ) -> Result<BTreeMap<MessageId, Vec<Piece>>, Error> {
        let query = words.query();
        let ids: Vec<String> = messages
            .iter()
            .map(|id| id.as_uuid().simple().to_string())
            .collect();
        let ids = serde_json::to_string(&ids).expect("IDs are JSON");
        self.index
            .read(move |conn| {
                // One pass over the matches, as core's search does.
                let mut find = conn.prepare(&format!(
                    "SELECT m.message, {}, {} FROM words JOIN messages m ON m.id = words.rowid
                     WHERE words MATCH ?1
                       AND +words.rowid IN (SELECT n.id FROM json_each(?2) wanted
                                            JOIN messages n ON n.message = unhex(wanted.value))",
                    snippet_sql("words", TEXT_COLUMN),
                    snippet_sql("words", FILES_COLUMN),
                ))?;
                let mut rows = find.query((query, ids))?;
                let mut lines = BTreeMap::new();
                while let Some(row) = rows.next()? {
                    let line = [row.get::<_, String>(1)?, row.get(2)?]
                        .iter()
                        .map(|line| pieces(line))
                        .find(|line| line.iter().any(|piece| piece.matched));
                    if let Some(line) = line {
                        lines.insert(MessageId::from_uuid(row.get(0)?), near(line));
                    }
                }
                Ok(lines)
            })
            .await
    }
}

/// The most characters before the first matching word in a line. A row has
/// room for few, and cuts off the end.
const BEFORE: usize = 30;

/// `line` with its start cut off, if the first word that matched is far
/// into it.
fn near(mut line: Vec<Piece>) -> Vec<Piece> {
    let first = line.iter().position(|piece| piece.matched).unwrap_or(0);
    let before: String = line.drain(..first).map(|piece| piece.text).collect();
    let length = before.chars().count();
    let text = match before.char_indices().nth(length.saturating_sub(BEFORE)) {
        // From the next whole word, where words have spaces between them.
        Some((at, _)) if length > BEFORE => {
            let kept = &before[at..];
            let word = kept.find(char::is_whitespace).unwrap_or(0);
            format!("…{}", kept[word..].trim_start())
        }
        _ => before,
    };
    if !text.is_empty() {
        line.insert(
            0,
            Piece {
                text,
                matched: false,
            },
        );
    }
    line
}

/// The most messages looked up one by one rather than walked to.
const FEW: usize = 1000;

fn bytes(of: &[u8]) -> Value {
    Value::Blob(of.to_vec())
}

/// Walks a list from its newest message, and takes the conversations whose
/// newest message with what's wanted comes after `after`.
fn walk(
    conn: &rusqlite::Connection,
    owner: UserId,
    view: View,
    wanted: &Wanted,
    matched: Option<HashSet<MessageId>>,
    after: Option<Place>,
    limit: usize,
) -> Result<(Vec<Found>, Option<Place>), Error> {
    // Refuses someone else's mailbox, even when nothing matched.
    shows_removed(conn, owner, view)?;
    if matched.as_ref().is_some_and(HashSet::is_empty) {
        return Ok((Vec::new(), None));
    }
    let mut values = Vec::new();
    let mut sql = "SELECT m.thread_id, m.received_at AS at, m.id AS id FROM ".to_owned();
    // CROSS JOIN goes through them in this order.
    let few = matched.as_ref().filter(|matched| matched.len() <= FEW);
    if let Some(few) = few {
        let ids: Vec<String> = few
            .iter()
            .map(|id| id.as_uuid().simple().to_string())
            .collect();
        values.push(serde_json::to_string(&ids).expect("IDs are JSON").into());
        sql.push_str("json_each(?) few CROSS JOIN mail_messages m ON m.id = unhex(few.value)");
    }
    match (view, few) {
        (View::Mailbox(_), Some(_)) => {
            sql.push_str(" CROSS JOIN mail_placements p ON p.message_id = m.id");
        }
        (View::Mailbox(_), None) => {
            sql = "SELECT m.thread_id, p.received_at AS at, p.message_id AS id
                   FROM mail_placements p CROSS JOIN mail_messages m ON m.id = p.message_id"
                .to_owned();
        }
        (View::Starred | View::All | View::Scheduled, Some(_)) => {}
        (View::Starred | View::All | View::Scheduled, None) => sql.push_str("mail_messages m"),
    }
    sql.push_str(" WHERE m.owner_id = ?");
    values.push(bytes(owner.as_uuid().as_bytes()));
    match view {
        View::Mailbox(id) => {
            sql.push_str(" AND p.mailbox_id = ?");
            values.push(bytes(id.as_uuid().as_bytes()));
        }
        View::Starred | View::All | View::Scheduled => sql.push_str(" AND m.removed_at IS NULL"),
    }
    if wanted.unread {
        sql.push_str(" AND m.seen = 0");
    }
    if wanted.starred || view == View::Starred {
        sql.push_str(" AND m.starred = 1");
    }
    if wanted.files {
        sql.push_str(" AND m.files = 1");
    }
    for (limit, time) in [
        (" AND m.received_at >= ?", &wanted.since),
        (" AND m.received_at < ?", &wanted.until),
    ] {
        if let Some(time) = time {
            sql.push_str(limit);
            values.push(time.clone().into());
        }
    }
    sql.push_str(" ORDER BY at DESC, id DESC");

    let mut statement = conn.prepare_cached(&sql)?;
    let mut rows = statement.query(params_from_iter(values))?;
    // Those on the pages before count too, so an older message doesn't
    // bring a conversation back.
    let mut seen: HashSet<ThreadId> = HashSet::new();
    let mut places: Vec<(ThreadId, Place)> = Vec::new();
    while places.len() <= limit
        && let Some(row) = rows.next()?
    {
        let id = MessageId::from_uuid(row.get(2)?);
        if matched
            .as_ref()
            .is_some_and(|matched| !matched.contains(&id))
        {
            continue;
        }
        let thread = ThreadId::from_uuid(row.get(0)?);
        if !seen.insert(thread) {
            continue;
        }
        let at: String = row.get(1)?;
        let shown = after
            .as_ref()
            .is_some_and(|Place(last, last_id)| (&at, id) >= (last, *last_id));
        if !shown {
            places.push((thread, Place(at, id)));
        }
    }
    let more = places.len() > limit;
    places.truncate(limit);
    let next = more
        .then(|| places.last().map(|(_, place)| place.clone()))
        .flatten();
    let threads: Vec<ThreadId> = places.iter().map(|(thread, _)| *thread).collect();
    let mut messages = messages_of(conn, owner, &threads, view)?;
    let found = places
        .into_iter()
        .map(|(id, Place(at, message))| Found {
            conversation: Conversation {
                id,
                messages: messages.remove(&id).unwrap_or_default(),
                at,
            },
            message,
            line: None,
        })
        .collect();
    Ok((found, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(before: &str) -> String {
        let piece = |text: &str, matched| Piece {
            text: text.to_owned(),
            matched,
        };
        near(vec![
            piece(before, false),
            piece("lake", true),
            piece(" is cold", false),
        ])
        .into_iter()
        .map(|piece| piece.text)
        .collect()
    }

    #[test]
    fn a_line_starts_close_to_the_words() {
        assert_eq!(line(""), "lake is cold");
        assert_eq!(line("…so the "), "…so the lake is cold");
        assert_eq!(
            line("…and on Thursday, Kim wrote: I think the "),
            "…Kim wrote: I think the lake is cold"
        );
        // Japanese has no spaces to cut at.
        let long = line(&"湖".repeat(60));
        assert_eq!(long.chars().count(), 1 + BEFORE + 12);
    }
}
