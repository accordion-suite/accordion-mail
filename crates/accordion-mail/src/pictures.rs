//! Pictures from the internet in messages (decision 44). They stay hidden
//! until the reader asks, once or always for a sender. Then the server
//! fetches them, so the sender sees the server's address rather than the
//! reader's device, and the browser only ever asks this server.
//!
//! The page asks for a picture by its place in the message
//! ([`crate::show::Shown::remote`]), so the server only fetches addresses
//! the reader's own message has. What comes back is shown only if it's a
//! picture of a kind every browser shows, whatever the other server says
//! it is.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use accordion_core::db::{Database, Migration};
use accordion_core::sql_now;
use accordion_core::storage::ContentHash;
use accordion_module::Internet;
use accordion_module::internet::FetchError;
use accordion_types::UserId;
use tokio::sync::Semaphore;

use crate::store::Error;

pub(crate) const MIGRATION: Migration = Migration {
    version: 11,
    name: "Show pictures from some senders",
    sql: "
        -- Senders whose pictures from the internet each person always sees.
        CREATE TABLE mail_picture_senders (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            -- In lowercase.
            address TEXT NOT NULL,
            added_at TEXT NOT NULL,
            PRIMARY KEY (owner_id, address)
        ) STRICT, WITHOUT ROWID;
    ",
};

/// The largest picture fetched.
pub(crate) const MAX_PICTURE: usize = 10 * 1024 * 1024;

/// How many pictures are fetched at once, over everyone.
const FETCHES: usize = 6;

/// How much the server keeps of pictures it fetched, so a message opened
/// again doesn't fetch them again, and for how long.
const KEPT_BYTES: usize = 64 * 1024 * 1024;
const KEPT_FOR: Duration = Duration::from_secs(60 * 60);

/// How many messages' lists of addresses are kept.
const KEPT_LISTS: usize = 256;

/// The most senders one person always sees pictures from.
pub(crate) const MAX_SENDERS: i64 = 1000;

/// Pictures fetched for readers, shared by everyone's requests.
#[derive(Clone)]
pub(crate) struct Pictures {
    internet: Arc<dyn Internet>,
    fetches: Arc<Semaphore>,
    kept: Arc<Mutex<Kept>>,
}

#[derive(Default)]
struct Kept {
    /// Each message's addresses, by its contents.
    lists: HashMap<ContentHash, Arc<Vec<String>>>,
    list_order: VecDeque<ContentHash>,
    /// Pictures, by address: their kind, contents, and when they came.
    pictures: HashMap<String, (&'static str, Arc<Vec<u8>>, Instant)>,
    picture_order: VecDeque<String>,
    bytes: usize,
}

/// Why a picture can't be shown.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Missing {
    /// It isn't there, isn't a picture, or isn't on the public internet.
    Gone,
    /// The other server didn't answer, so it may work later.
    Failed,
}

impl Pictures {
    pub(crate) fn new(internet: Arc<dyn Internet>) -> Self {
        Self {
            internet,
            fetches: Arc::new(Semaphore::new(FETCHES)),
            kept: Arc::default(),
        }
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The addresses of a message's pictures, if they're kept.
    pub(crate) fn list(&self, message: ContentHash) -> Option<Arc<Vec<String>>> {
        self.kept().lists.get(&message).cloned()
    }

    /// Keeps a message's addresses, which only the sandbox can read.
    pub(crate) fn keep_list(
        &self,
        message: ContentHash,
        addresses: Vec<String>,
    ) -> Arc<Vec<String>> {
        let addresses = Arc::new(addresses);
        let mut kept = self.kept();
        if kept.lists.insert(message, addresses.clone()).is_none() {
            kept.list_order.push_back(message);
            while kept.list_order.len() > KEPT_LISTS {
                if let Some(old) = kept.list_order.pop_front() {
                    kept.lists.remove(&old);
                }
            }
        }
        addresses
    }

    /// The picture at `address`: its kind and contents.
    pub(crate) async fn fetch(
        &self,
        address: &str,
    ) -> Result<(&'static str, Arc<Vec<u8>>), Missing> {
        if let Some(found) = self.kept_picture(address) {
            return Ok(found);
        }
        let _turn = self.fetches.acquire().await.expect("it's never closed");
        // Another request may have fetched it meanwhile.
        if let Some(found) = self.kept_picture(address) {
            return Ok(found);
        }
        let fetched = self
            .internet
            .fetch(address, MAX_PICTURE)
            .await
            .map_err(|err| match err {
                FetchError::Failed(why) => {
                    tracing::debug!(%why, "couldn't fetch a picture");
                    Missing::Failed
                }
                FetchError::NotPublic | FetchError::TooBig | FetchError::Status(_) => Missing::Gone,
            })?;
        let kind = picture_kind(&fetched.body).ok_or(Missing::Gone)?;
        let body = Arc::new(fetched.body);
        self.keep_picture(address, kind, body.clone());
        Ok((kind, body))
    }

    fn kept_picture(&self, address: &str) -> Option<(&'static str, Arc<Vec<u8>>)> {
        let kept = self.kept();
        let (kind, body, at) = kept.pictures.get(address)?;
        (at.elapsed() < KEPT_FOR).then(|| (*kind, body.clone()))
    }

    fn keep_picture(&self, address: &str, kind: &'static str, body: Arc<Vec<u8>>) {
        if body.len() > KEPT_BYTES / 8 {
            return;
        }
        let mut kept = self.kept();
        let size = body.len();
        if let Some((_, old, _)) = kept
            .pictures
            .insert(address.to_owned(), (kind, body, Instant::now()))
        {
            kept.bytes -= old.len();
        } else {
            kept.picture_order.push_back(address.to_owned());
        }
        kept.bytes += size;
        while kept.bytes > KEPT_BYTES {
            let Some(old) = kept.picture_order.pop_front() else {
                break;
            };
            if let Some((_, body, _)) = kept.pictures.remove(&old) {
                kept.bytes -= body.len();
            }
        }
    }
}

/// What `contents` is, by how it starts, if it's a picture every browser
/// shows. Pictures drawn from instructions, such as SVG, aren't.
pub(crate) fn picture_kind(contents: &[u8]) -> Option<&'static str> {
    let starts = |prefix: &[u8]| contents.starts_with(prefix);
    if starts(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if starts(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if starts(b"GIF87a") || starts(b"GIF89a") {
        Some("image/gif")
    } else if contents.len() >= 12 && starts(b"RIFF") && &contents[8..12] == b"WEBP" {
        Some("image/webp")
    } else if contents.len() >= 12
        && &contents[4..8] == b"ftyp"
        && matches!(&contents[8..12], b"avif" | b"avis")
    {
        Some("image/avif")
    } else if starts(b"BM") && contents.len() > 26 {
        Some("image/bmp")
    } else {
        None
    }
}

// Senders whose pictures someone always sees.

/// The senders `owner` always sees pictures from, newest first.
pub(crate) async fn senders(db: &Database, owner: UserId) -> Result<Vec<String>, Error> {
    db.read(move |conn| {
        let mut query = conn.prepare_cached(
            "SELECT address FROM mail_picture_senders WHERE owner_id = ?1
             ORDER BY added_at DESC, address",
        )?;
        let found = query
            .query_map([owner.as_uuid()], |row| row.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok::<_, Error>(found)
    })
    .await
}

/// Always shows `owner` pictures from `sender`. False if they have as
/// many senders as they can.
pub(crate) async fn add_sender(
    db: &Database,
    owner: UserId,
    sender: String,
) -> Result<bool, Error> {
    db.write(move |tx| {
        crate::store::ensure_account(tx, owner)?;
        let count: i64 = tx
            .prepare_cached("SELECT count(*) FROM mail_picture_senders WHERE owner_id = ?1")?
            .query_row([owner.as_uuid()], |row| row.get(0))?;
        if count >= MAX_SENDERS {
            return Ok(false);
        }
        tx.prepare_cached(concat!(
            "INSERT OR IGNORE INTO mail_picture_senders (owner_id, address, added_at)
             VALUES (?1, ?2, ",
            sql_now!(),
            ")"
        ))?
        .execute((owner.as_uuid(), sender.to_lowercase()))?;
        Ok::<_, Error>(true)
    })
    .await
}

/// Stops always showing `owner` pictures from `sender`.
pub(crate) async fn remove_sender(
    db: &Database,
    owner: UserId,
    sender: String,
) -> Result<(), Error> {
    db.write(move |tx| {
        tx.prepare_cached("DELETE FROM mail_picture_senders WHERE owner_id = ?1 AND address = ?2")?
            .execute((owner.as_uuid(), sender.to_lowercase()))?;
        Ok::<_, Error>(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_pictures_by_how_they_start() {
        assert_eq!(picture_kind(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(picture_kind(b"\xff\xd8\xff\xe0"), Some("image/jpeg"));
        assert_eq!(picture_kind(b"GIF89a.."), Some("image/gif"));
        assert_eq!(picture_kind(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(picture_kind(b"\0\0\0\x1cftypavif"), Some("image/avif"));
        for not in [
            &b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"[..],
            b"<html><img src=x onerror=alert(1)>",
            b"%PDF-1.7",
            b"",
            b"GIF8",
        ] {
            assert_eq!(picture_kind(not), None);
        }
    }
}
