//! Messages that wait before they go: for a few seconds after Send, so it
//! can be undone, or until a time the writer chose. And signatures.
//!
//! A waiting message stays a draft, with the time it goes ([`MIGRATION`]),
//! so a crash or a closed browser loses nothing, and canceling makes it a
//! draft again. When it's due, [`Later`] sends it as Send would have, from
//! what the draft says then. If it can't go, it's a draft again, with why,
//! and a message in the writer's Inbox says so.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use accordion_core::db::rusqlite::{self, Connection, OptionalExtension, Transaction};
use accordion_core::db::{Database, Migration};
use accordion_module::{ApiError, Stopping};
use accordion_types::{MessageId, ThreadId, UserId};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::OWNER;
use crate::api::MailState;
use crate::bell::ring;
use crate::compose::Letter;
use crate::message::Person;
use crate::store::{Error, Insert, Role, Store, arrange, ensure_account, insert, role_id};

pub(crate) const MIGRATION: Migration = Migration {
    version: 18,
    name: "Send later, undo sending, and sign messages",
    sql: "
        -- When a draft goes, while it waits to.
        ALTER TABLE mail_drafts ADD COLUMN send_at TEXT;
        -- 1 while it waits only for its writer to undo sending it, which
        -- no list shows.
        ALTER TABLE mail_drafts ADD COLUMN held INTEGER NOT NULL DEFAULT 0
            CHECK (held IN (0, 1));
        -- How often the server had a problem sending it.
        ALTER TABLE mail_drafts ADD COLUMN tries INTEGER NOT NULL DEFAULT 0;
        -- Why it didn't go when it was due, until it's changed.
        ALTER TABLE mail_drafts ADD COLUMN problem TEXT;
        CREATE INDEX mail_drafts_send_at ON mail_drafts (send_at)
            WHERE send_at IS NOT NULL;

        -- How each person writes. No row: as [`Writing::default`] says.
        CREATE TABLE mail_writing (
            owner_id BLOB PRIMARY KEY REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            undo_seconds INTEGER NOT NULL,
            sign_answers INTEGER NOT NULL CHECK (sign_answers IN (0, 1))
        ) STRICT, WITHOUT ROWID;

        -- A signature for each address someone sends from: '' for their
        -- own here, whatever it is, or an account elsewhere's.
        CREATE TABLE mail_signatures (
            owner_id BLOB NOT NULL REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            address TEXT NOT NULL,
            text TEXT NOT NULL,
            PRIMARY KEY (owner_id, address)
        ) STRICT, WITHOUT ROWID;
    ",
};

/// How long sending can be undone for, in seconds. 0 sends at once.
pub(crate) const UNDO_CHOICES: [u32; 5] = [0, 5, 10, 20, 30];

/// The longest signature, in characters.
pub(crate) const MAX_SIGNATURE: usize = 10_000;

/// How often the server tries again after a problem sending a message
/// that was due, before it gives up and says so.
const TRIES: i64 = 3;

/// How long until the next try after a problem, times the tries so far.
const TRY_AGAIN: Duration = Duration::from_secs(5 * 60);

/// How long it waits when nothing is waiting, or after a problem looking.
const LONGEST: Duration = Duration::from_secs(10 * 60);

/// A time as the database writes it.
const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')";

/// How someone writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Writing {
    /// How long a sent message waits in case it's undone. 0 sends at once.
    pub undo_seconds: u32,
    /// Whether answers get the signature, as new messages do.
    pub sign_answers: bool,
}

impl Default for Writing {
    fn default() -> Self {
        Self {
            undo_seconds: 10,
            sign_answers: true,
        }
    }
}

/// How `owner` writes.
pub(crate) fn writing(conn: &Connection, owner: UserId) -> rusqlite::Result<Writing> {
    Ok(conn
        .prepare_cached("SELECT undo_seconds, sign_answers FROM mail_writing WHERE owner_id = ?1")?
        .query_row([owner.as_uuid()], |row| {
            Ok(Writing {
                undo_seconds: row.get(0)?,
                sign_answers: row.get(1)?,
            })
        })
        .optional()?
        .unwrap_or_default())
}

/// Changes how `owner` writes. An undo time that isn't one of the choices
/// is refused as `None`.
pub(crate) async fn set_writing(
    db: &Database,
    owner: UserId,
    writing: Writing,
) -> Result<Option<()>, Error> {
    if !UNDO_CHOICES.contains(&writing.undo_seconds) {
        return Ok(None);
    }
    db.write(move |tx| {
        ensure_account(tx, owner)?;
        tx.execute(
            "INSERT INTO mail_writing (owner_id, undo_seconds, sign_answers) VALUES (?1, ?2, ?3)
             ON CONFLICT (owner_id) DO UPDATE
             SET undo_seconds = excluded.undo_seconds, sign_answers = excluded.sign_answers",
            (owner.as_uuid(), writing.undo_seconds, writing.sign_answers),
        )?;
        Ok::<_, Error>(Some(()))
    })
    .await
}

/// `owner`'s signatures, by address: '' for their own here.
pub(crate) fn signatures(
    conn: &Connection,
    owner: UserId,
) -> rusqlite::Result<BTreeMap<String, String>> {
    conn.prepare_cached("SELECT address, text FROM mail_signatures WHERE owner_id = ?1")?
        .query_map([owner.as_uuid()], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect()
}

/// Gives `owner`'s address a signature, or takes it away when `text` is
/// empty. `address` is '' for their own here.
pub(crate) async fn set_signature(
    db: &Database,
    owner: UserId,
    address: String,
    text: String,
) -> Result<(), Error> {
    let text = tidy_signature(&text);
    db.write(move |tx| {
        ensure_account(tx, owner)?;
        if text.is_empty() {
            tx.execute(
                "DELETE FROM mail_signatures WHERE owner_id = ?1 AND address = ?2",
                (owner.as_uuid(), &address),
            )?;
        } else {
            tx.execute(
                "INSERT INTO mail_signatures (owner_id, address, text) VALUES (?1, ?2, ?3)
                 ON CONFLICT (owner_id, address) DO UPDATE SET text = excluded.text",
                (owner.as_uuid(), &address, &text),
            )?;
        }
        Ok::<_, Error>(())
    })
    .await
}

/// A signature as it's kept: lines without spaces at their ends, no blank
/// lines around it, and no longer than [`MAX_SIGNATURE`].
fn tidy_signature(text: &str) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    let text = lines.join("\n");
    let text = text.trim_matches('\n');
    text.chars()
        .filter(|one| *one == '\n' || !one.is_control())
        .take(MAX_SIGNATURE)
        .collect()
}

/// Puts a signature under a message's text, before what it quotes.
pub(crate) fn sign(html: &mut String, text: &mut String, signature: &str) {
    let lines: Vec<String> = signature
        .lines()
        .map(|line| match line {
            "" => "<br>".to_owned(),
            line => crate::compose::escaped(line),
        })
        .collect();
    html.push_str(&format!(
        "<div class=\"accordion_signature\"><br>{}</div>",
        lines
            .into_iter()
            .map(|line| format!("<div>{line}</div>"))
            .collect::<String>()
    ));
    let above = text.trim_end();
    *text = match above.is_empty() {
        true => signature.to_owned(),
        false => format!("{above}\n\n{signature}"),
    };
}

/// Stops a message waiting to be sent, as it goes to Trash or Spam.
pub(crate) fn stop(tx: &Transaction<'_>, id: MessageId) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE mail_drafts SET send_at = NULL, held = 0, tries = 0
         WHERE message_id = ?1 AND send_at IS NOT NULL",
        [id.as_uuid()],
    )?;
    Ok(())
}

/// Whether a draft may be sent now: `due` for one that waited, or not for
/// one sent straight away.
pub(crate) fn check_due(tx: &Transaction<'_>, id: MessageId, due: bool) -> Result<(), Error> {
    let (waiting, ready): (bool, bool) = tx.query_row(
        &format!(
            "SELECT send_at IS NOT NULL, coalesce(send_at <= {NOW}, 0) FROM mail_drafts
             WHERE message_id = ?1"
        ),
        [id.as_uuid()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    match (due, waiting) {
        (true, true) if ready => Ok(()),
        (true, _) => Err(Error::NotDue),
        (false, true) => Err(Error::Waiting),
        (false, false) => Ok(()),
    }
}

/// Refuses to change a draft that's waiting to be sent.
pub(crate) fn not_waiting(conn: &Connection, id: MessageId) -> Result<(), Error> {
    let waiting: bool = conn
        .query_row(
            "SELECT send_at IS NOT NULL FROM mail_drafts WHERE message_id = ?1",
            [id.as_uuid()],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(false);
    match waiting {
        true => Err(Error::Waiting),
        false => Ok(()),
    }
}

/// When each of these messages goes, of those a list shows as waiting.
pub(crate) async fn scheduled(
    db: &Database,
    ids: Vec<MessageId>,
) -> Result<HashMap<MessageId, String>, Error> {
    db.read(move |conn| {
        let mut find = conn.prepare_cached(
            "SELECT send_at FROM mail_drafts
             WHERE message_id = ?1 AND send_at IS NOT NULL AND held = 0",
        )?;
        let mut found = HashMap::new();
        for id in ids {
            if let Some(at) = find
                .query_row([id.as_uuid()], |row| row.get::<_, String>(0))
                .optional()?
            {
                found.insert(id, at);
            }
        }
        Ok(found)
    })
    .await
}

/// How many of `owner`'s messages are waiting until a time they chose.
pub(crate) fn scheduled_count(conn: &Connection, owner: UserId) -> rusqlite::Result<u64> {
    conn.prepare_cached(
        "SELECT count(*) FROM mail_drafts d JOIN mail_messages m ON m.id = d.message_id
         WHERE m.owner_id = ?1 AND d.send_at IS NOT NULL AND d.held = 0
           AND m.removed_at IS NULL",
    )?
    .query_row([owner.as_uuid()], |row| row.get::<_, i64>(0))
    .map(i64::unsigned_abs)
}

/// A waiting message that's due.
struct Due {
    owner: UserId,
    id: MessageId,
    version: i64,
    tries: i64,
}

impl Store {
    /// Leaves one of `owner`'s drafts to go later: at `at`, a time as a
    /// browser writes one, or with `None`, once the time to undo it has
    /// gone. Returns when it goes. `version` is the one that goes, which
    /// has to be the last one saved.
    pub(crate) async fn hold(
        &self,
        owner: UserId,
        id: MessageId,
        version: i64,
        at: Option<String>,
    ) -> Result<String, Error> {
        let send_at = self
            .db
            .write(move |tx| {
                crate::drafts::check(tx, owner, id, Some(version))?;
                let (send_at, held): (Option<String>, bool) = match at {
                    Some(at) => {
                        let send_at: Option<String> = tx
                            .query_row(
                                "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', ?1)
                             WHERE julianday(?1) > julianday('now')
                               AND julianday(?1) < julianday('now') + 366",
                                [at],
                                |row| row.get(0),
                            )
                            .optional()?
                            .flatten();
                        (Some(send_at.ok_or(Error::SendAt)?), false)
                    }
                    None => {
                        let seconds = writing(tx, owner)?.undo_seconds.max(1);
                        let send_at = tx.query_row(
                            "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)",
                            [format!("+{seconds} seconds")],
                            |row| row.get(0),
                        )?;
                        (send_at, true)
                    }
                };
                let changed = tx.execute(
                    "UPDATE mail_drafts SET send_at = ?2, held = ?3, tries = 0, problem = NULL
                     WHERE message_id = ?1 AND send_at IS NULL",
                    (id.as_uuid(), &send_at, held),
                )?;
                if changed == 0 {
                    return Err(Error::Waiting);
                }
                Ok(send_at.expect("it was just set"))
            })
            .await?;
        self.later.notify_one();
        self.tell(owner);
        Ok(send_at)
    }

    /// Makes a message that's waiting to be sent a draft again. One that's
    /// gone is refused as [`Error::NoDraft`].
    pub(crate) async fn cancel_send(&self, owner: UserId, id: MessageId) -> Result<(), Error> {
        self.db
            .write(move |tx| {
                crate::drafts::check(tx, owner, id, None)?;
                // Its windows load it again.
                tx.execute(
                    "UPDATE mail_drafts SET send_at = NULL, held = 0, tries = 0,
                         version = version + 1
                     WHERE message_id = ?1 AND send_at IS NOT NULL",
                    [id.as_uuid()],
                )?;
                Ok::<_, Error>(())
            })
            .await?;
        self.tell(owner);
        Ok(())
    }

    /// Waiting messages that are due, the longest due first.
    async fn due_sends(&self) -> Result<Vec<Due>, Error> {
        self.db
            .read(|conn| {
                conn.prepare_cached(&format!(
                    "SELECT m.owner_id, d.message_id, d.version, d.tries
                     FROM mail_drafts d JOIN mail_messages m ON m.id = d.message_id
                     WHERE d.send_at <= {NOW} AND m.removed_at IS NULL
                     ORDER BY d.send_at LIMIT 50"
                ))?
                .query_map([], |row| {
                    Ok(Due {
                        owner: UserId::from_uuid(row.get(0)?),
                        id: MessageId::from_uuid(row.get(1)?),
                        version: row.get(2)?,
                        tries: row.get(3)?,
                    })
                })?
                .collect::<Result<_, _>>()
                .map_err(Error::from)
            })
            .await
    }

    /// How long until the next waiting message is due.
    async fn next_send(&self) -> Result<Duration, Error> {
        let seconds: Option<f64> = self
            .db
            .read(|conn| {
                conn.query_row(
                    "SELECT (julianday(min(d.send_at)) - julianday('now')) * 86400
                     FROM mail_drafts d JOIN mail_messages m ON m.id = d.message_id
                     WHERE d.send_at IS NOT NULL AND m.removed_at IS NULL",
                    [],
                    |row| row.get(0),
                )
                .map_err(Error::from)
            })
            .await?;
        Ok(seconds.map_or(LONGEST, |seconds| {
            Duration::from_secs_f64(seconds.clamp(0.05, LONGEST.as_secs_f64()))
        }))
    }

    /// Tries a waiting message again later, after the server had a
    /// problem sending it.
    async fn try_later(&self, due: &Due) -> Result<(), Error> {
        let (id, tries) = (due.id, due.tries + 1);
        let wait = TRY_AGAIN.as_secs() * tries.unsigned_abs();
        self.db
            .write(move |tx| {
                tx.execute(
                    "UPDATE mail_drafts SET tries = ?2,
                         send_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?3)
                     WHERE message_id = ?1 AND send_at IS NOT NULL",
                    (id.as_uuid(), tries, format!("+{wait} seconds")),
                )
            })
            .await?;
        Ok(())
    }

    /// Makes a waiting message a draft again because it can't go, and puts
    /// a message that says why in its writer's Inbox, in one go if there's
    /// room for it.
    async fn unsent(&self, due: &Due, why: String, notice: Vec<u8>) -> Result<(), Error> {
        let (owner, id) = (due.owner, due.id);
        let put_back = move |tx: &Transaction<'_>, why: &str| -> Result<(), Error> {
            tx.execute(
                "UPDATE mail_drafts SET send_at = NULL, held = 0, tries = 0, problem = ?2,
                     version = version + 1
                 WHERE message_id = ?1",
                (id.as_uuid(), why),
            )?;
            Ok(())
        };
        let told = MessageId::generate();
        let reason = why.clone();
        let stored = self
            .storage
            .store_for(
                owner,
                OWNER,
                &told.to_string(),
                &notice[..],
                move |tx, blob| {
                    put_back(tx, &reason)?;
                    ensure_account(tx, owner)?;
                    let insertion = Insert {
                        id: told,
                        thread: ThreadId::generate(),
                        blob,
                        received: None,
                    };
                    let _ = insert(tx, owner, insertion)?;
                    let inbox = [role_id(tx, owner, Role::Inbox)?].into();
                    arrange(tx, owner, told, &inbox, &Default::default())?;
                    ring(tx, told)?;
                    Ok::<_, Error>(())
                },
            )
            .await;
        if let Err(err) = stored {
            tracing::warn!(%err, "couldn't say a waiting message wasn't sent");
            self.db.write(move |tx| put_back(tx, &why)).await?;
        }
        self.unread.notify_one();
        self.tell(owner);
        Ok(())
    }
}

/// Sends waiting messages as they come due.
pub(crate) struct Later {
    state: MailState,
}

impl Later {
    pub(crate) fn new(state: MailState) -> Self {
        Self { state }
    }

    /// Sends messages as they come due, until Mail stops.
    pub(crate) async fn run(self, stopping: Stopping) {
        let mut stopping = std::pin::pin!(stopping.wait());
        loop {
            let pause = tokio::select! {
                pause = self.round() => pause.unwrap_or_else(|err| {
                    tracing::warn!(%err, "couldn't look for messages to send");
                    LONGEST
                }),
                () = &mut stopping => return,
            };
            tokio::select! {
                () = self.state.store.later.notified() => {}
                () = tokio::time::sleep(pause) => {}
                () = &mut stopping => return,
            }
        }
    }

    /// Sends everything that's due, and returns how long until the next
    /// is.
    async fn round(&self) -> Result<Duration, Error> {
        loop {
            let due = self.state.store.due_sends().await?;
            if due.is_empty() {
                break;
            }
            for one in due {
                self.send(one).await?;
            }
        }
        self.state.store.next_send().await
    }

    async fn send(&self, due: Due) -> Result<(), Error> {
        let store = &self.state.store;
        let directory = match self.state.addresses.directory().await {
            Ok(directory) => directory,
            Err(_) => return store.try_later(&due).await,
        };
        let Some(writer) = directory.user(due.owner) else {
            // Their account is going.
            return Ok(());
        };
        let refused = match self
            .state
            .outgoing(&writer, due.id, due.version, true, false)
            .await
        {
            Ok(outgoing) => match store.send(due.owner, outgoing).await {
                Ok(_) => return Ok(()),
                // Canceled, changed, or deleted meanwhile.
                Err(Error::NotDue | Error::DraftChanged | Error::NoDraft | Error::DraftInTrash) => {
                    return Ok(());
                }
                Err(err) => ApiError::from(err),
            },
            Err(err) => err,
        };
        match refused.status() {
            StatusCode::NOT_FOUND | StatusCode::PRECONDITION_FAILED => Ok(()),
            status if status.is_server_error() && due.tries + 1 < TRIES => {
                store.try_later(&due).await
            }
            status => {
                let why = match status.is_server_error() {
                    true => "The server had a problem sending it. Try again, or ask your admin \
                             to check its log."
                        .to_owned(),
                    false => refused.message().to_owned(),
                };
                let notice = self.notice(&due, &writer, &why).await?;
                store.unsent(&due, why, notice).await
            }
        }
    }

    /// The message that tells a writer their waiting message didn't go.
    async fn notice(
        &self,
        due: &Due,
        writer: &accordion_core::identity::User,
        why: &str,
    ) -> Result<Vec<u8>, Error> {
        let subject = self
            .state
            .store
            .draft(due.owner, due.id)
            .await
            .map(|saved| saved.draft.subject)
            .unwrap_or_default();
        let host = self.state.addresses.host();
        let named = match subject.trim() {
            "" => "Your message".to_owned(),
            subject => format!("Your message \"{subject}\""),
        };
        Ok(Letter {
            id: format!("{}@{host}", MessageId::generate().as_uuid()),
            from: Person {
                name: Some("Accordion Mail".to_owned()),
                address: format!("mailer-daemon@{host}"),
            },
            to: vec![Person {
                name: Some(writer.display_name.clone()),
                address: format!("{}@{host}", writer.username),
            }],
            subject: "Your message wasn't sent".to_owned(),
            text: format!("{named} wasn't sent.\n\n{why}\n\nIt's in Drafts.\n"),
            automatic: true,
            ..Letter::default()
        }
        .write())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tidies_signatures() {
        assert_eq!(tidy_signature("\n\nSam  \nSkybro\r\n\n"), "Sam\nSkybro");
        assert_eq!(tidy_signature("a\u{7}b"), "ab");
        assert_eq!(tidy_signature(&"x".repeat(20_000)).len(), MAX_SIGNATURE);
    }

    #[test]
    fn signs_under_the_text() {
        let (mut html, mut text) = ("<p>Hi</p>".to_owned(), "Hi\n".to_owned());
        sign(&mut html, &mut text, "Sam <sam@example.com>\n\nSkybro");
        assert_eq!(text, "Hi\n\nSam <sam@example.com>\n\nSkybro");
        assert!(html.starts_with("<p>Hi</p><div class=\"accordion_signature\">"));
        assert!(html.contains("<div>Sam &lt;sam@example.com&gt;</div><div><br></div>"));
        let (mut html, mut text) = (String::new(), String::new());
        sign(&mut html, &mut text, "Sam");
        assert_eq!(text, "Sam");
    }
}
