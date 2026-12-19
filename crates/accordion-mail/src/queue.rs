//! Delivering sent messages to the people on this server they're for.
//! [`crate::outside`] takes the rest.
//!
//! Each person a message goes to has a row in `mail_deliveries` from the
//! moment it's sent. Giving it to them and taking the row away happen in
//! one transaction, so everyone gets it once, whatever happens between.
//!
//! When someone's storage is full, their mail waits and is tried again,
//! less and less often, for [`KEPT_FOR`]. Then the sender gets a message
//! saying it didn't arrive, as mail servers do.

use std::collections::BTreeSet;
use std::time::Duration;

use accordion_core::db::rusqlite::{self, OptionalExtension, Row, Transaction};
use accordion_core::identity::Identity;
use accordion_core::storage::{self, ContentHash};
use accordion_module::{Services, Stopping};
use accordion_types::{MessageId, ThreadId, UserId};

use crate::OWNER;
use crate::addresses::Addresses;
use crate::compose::{Letter, without_bcc};
use crate::drafts::keep_details;
use crate::message::{Person, Read};
use crate::store::{
    BATCH, Error, Insert, Reading, Role, Store, arrange, ensure_account, hash_from, insert, role_id,
};
use crate::{outside, threads};

/// How long a message is tried for, in days.
pub(crate) const KEPT_FOR: u32 = 3;

/// How long to wait when the queue itself can't be read.
const RETRY: Duration = Duration::from_secs(30);

/// The longest pause before looking again, since a computer that slept
/// doesn't count the time.
const LONGEST: Duration = Duration::from_secs(10 * 60);

/// How many minutes after each try the next one comes. The last goes on.
const WAITS: [u32; 5] = [1, 5, 15, 60, 240];

pub(crate) struct Queue {
    store: Store,
    identity: Identity,
    addresses: Addresses,
}

/// A message for one person.
struct Delivery {
    id: MessageId,
    message: MessageId,
    sender: UserId,
    hash: ContentHash,
    recipient: UserId,
    to: Person,
    tries: u32,
    /// Whether it's been tried for long enough.
    late: bool,
}

/// Why a message didn't reach someone, and so far or for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    Full,
    Problem,
    Gone,
}

impl Why {
    fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Problem | Self::Gone => "problem",
        }
    }
}

/// Someone a sent message hasn't reached yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undelivered {
    pub message: MessageId,
    pub to: Person,
    pub waits: Waits,
    /// When Accordion stops trying.
    pub until: String,
}

/// Why someone's copy of a message waits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Waits {
    /// Their storage here is full.
    Full,
    /// This server has a problem.
    Problem,
    /// Their mail server can't be reached.
    Unreachable,
    /// What their mail server said.
    Said(String),
    /// Their domain asks for encryption its servers' didn't pass.
    Insecure,
    /// The relay this server sends through didn't take it.
    Relay,
}

impl Queue {
    pub(crate) fn new(store: Store, services: &Services, addresses: Addresses) -> Self {
        Self {
            store,
            identity: services.identity.clone(),
            addresses,
        }
    }

    /// Delivers messages until Mail stops.
    pub(crate) async fn run(self, stopping: Stopping) {
        let mut stopping = std::pin::pin!(stopping.wait());
        loop {
            let pause = tokio::select! {
                pause = self.round() => pause.unwrap_or_else(|err| {
                    tracing::warn!(%err, "couldn't look for messages to deliver");
                    RETRY
                }),
                () = &mut stopping => return,
            };
            tokio::select! {
                () = self.store.outgoing.notified() => {}
                () = tokio::time::sleep(pause) => {}
                () = &mut stopping => return,
            }
        }
    }

    /// Delivers everything that's due, and returns how long until the next
    /// is.
    async fn round(&self) -> Result<Duration, Error> {
        loop {
            let due = self.due().await?;
            if due.is_empty() {
                break;
            }
            for delivery in due {
                self.deliver(delivery).await?;
            }
        }
        let next: Option<f64> = self
            .store
            .db
            .read(|conn| {
                conn.query_row(
                    "SELECT (julianday(min(next_at)) - julianday('now')) * 86400
                     FROM mail_deliveries",
                    [],
                    |row| row.get(0),
                )
                .map_err(Error::from)
            })
            .await?;
        Ok(next.map_or(LONGEST, |seconds| {
            Duration::from_secs_f64(seconds.clamp(0.1, LONGEST.as_secs_f64()))
        }))
    }

    async fn due(&self) -> Result<Vec<Delivery>, Error> {
        self.store
            .db
            .read(|conn| {
                conn.prepare(
                    "SELECT d.id, d.message_id, m.owner_id, m.blob, d.recipient, d.name,
                            d.address, d.tries, d.queued_at <
                                strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)
                     FROM mail_deliveries d JOIN mail_messages m ON m.id = d.message_id
                     WHERE d.next_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                     ORDER BY d.next_at LIMIT ?2",
                )?
                .query_map((format!("-{KEPT_FOR} days"), BATCH as i64), |row| {
                    Ok(Delivery {
                        id: MessageId::from_uuid(row.get(0)?),
                        message: MessageId::from_uuid(row.get(1)?),
                        sender: UserId::from_uuid(row.get(2)?),
                        hash: hash_from(row, 3)?,
                        recipient: UserId::from_uuid(row.get(4)?),
                        to: Person {
                            name: row.get(5)?,
                            address: row.get(6)?,
                        },
                        tries: row.get(7)?,
                        late: row.get(8)?,
                    })
                })?
                .collect::<Result<_, _>>()
                .map_err(Error::from)
            })
            .await
    }

    /// Tries one delivery, and notes how it went.
    async fn deliver(&self, delivery: Delivery) -> Result<(), Error> {
        let why = match self.identity.user(delivery.recipient).await {
            Ok(Some(_)) => match self.give(&delivery).await {
                Ok(()) => {
                    self.store.tell(delivery.recipient);
                    if delivery.tries > 0 {
                        // The sender's page said it was waiting.
                        self.store.tell(delivery.sender);
                    }
                    return Ok(());
                }
                Err(Error::Storage(storage::Error::QuotaFull)) => Why::Full,
                // Its sender deleted it for good a moment ago.
                Err(Error::NotFound) => return Ok(()),
                Err(err) => {
                    tracing::warn!(%err, message = %delivery.message, "couldn't deliver a message");
                    Why::Problem
                }
            },
            Ok(None) => Why::Gone,
            Err(err) => {
                tracing::warn!(%err, "couldn't look up who a message is for");
                Why::Problem
            }
        };
        if delivery.late || why == Why::Gone {
            match self.give_up(&delivery, why).await {
                Ok(()) => {
                    self.store.unread.notify_one();
                    self.store.tell(delivery.sender);
                    return Ok(());
                }
                Err(Error::NotFound) => return Ok(()),
                // Such as when the sender's storage is full too.
                Err(err) => {
                    tracing::warn!(%err, message = %delivery.message, "couldn't tell a sender their message didn't arrive");
                }
            }
        }
        self.wait(&delivery, why).await
    }

    /// Puts the message in the recipient's Inbox, and takes it out of the
    /// queue.
    async fn give(&self, delivery: &Delivery) -> Result<(), Error> {
        let sent = self
            .store
            .message(delivery.sender, delivery.message)
            .await?;
        // What the reader found in the sender's is true of theirs too,
        // apart from who got a blind copy.
        let read = match sent.reading {
            Reading::Done(read) => Some(Read {
                bcc: Vec::new(),
                ..*read
            }),
            Reading::Waiting | Reading::Failed => None,
        };
        let contents = without_bcc(&self.store.contents(delivery.hash).await?);
        let read_later = read.is_none();
        self.put(delivery.id, delivery.recipient, contents, read)
            .await?;
        if read_later {
            self.store.unread.notify_one();
        }
        Ok(())
    }

    /// Tells the sender that a message didn't reach someone, and takes it
    /// out of the queue.
    async fn give_up(&self, delivery: &Delivery, why: Why) -> Result<(), Error> {
        let reason = match why {
            Why::Full => format!(
                "Their storage was full for {KEPT_FOR} days. Ask them to make room, then send \
                 it again."
            ),
            Why::Gone => "They don't have an account on this server any more.".to_owned(),
            Why::Problem => format!(
                "The server had a problem for {KEPT_FOR} days. Ask your admin to check its log, \
                 then send it again."
            ),
        };
        let failed = Undeliverable {
            id: delivery.id,
            message: delivery.message,
            sender: delivery.sender,
            to: &delivery.to,
            reason,
        };
        let (identity, addresses) = (&self.identity, &self.addresses);
        failed.tell(&self.store, identity, addresses, finish).await
    }

    async fn put(
        &self,
        id: MessageId,
        owner: UserId,
        contents: Vec<u8>,
        read: Option<Read>,
    ) -> Result<(), Error> {
        put(&self.store, id, owner, contents, read, finish).await
    }

    /// Leaves a delivery for later.
    async fn wait(&self, delivery: &Delivery, why: Why) -> Result<(), Error> {
        let id = delivery.id;
        let minutes = WAITS[WAITS.len().min(delivery.tries as usize + 1) - 1];
        self.store
            .db
            .write(move |tx| {
                tx.execute(
                    "UPDATE mail_deliveries SET tries = tries + 1, why = ?2,
                         next_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?3)
                     WHERE id = ?1",
                    (id.as_uuid(), why.as_str(), format!("+{minutes} minutes")),
                )
            })
            .await
            .map_err(Error::from)?;
        if delivery.tries == 0 {
            self.store.tell(delivery.sender);
        }
        Ok(())
    }
}

/// A message that didn't reach someone, for good.
pub(crate) struct Undeliverable<'a> {
    /// The delivery, whose ID the message about it takes.
    pub id: MessageId,
    pub message: MessageId,
    pub sender: UserId,
    pub to: &'a Person,
    /// Why, in a sentence or two, with what the sender can do.
    pub reason: String,
}

impl Undeliverable<'_> {
    /// Puts a message that says so in the sender's Inbox, in the
    /// transaction where `finish` takes the delivery away.
    pub(crate) async fn tell(
        self,
        store: &Store,
        identity: &Identity,
        addresses: &Addresses,
        finish: Finish,
    ) -> Result<(), Error> {
        let sent = store.message(self.sender, self.message).await?;
        let Some(sender) = identity.user(self.sender).await.ok().flatten() else {
            return Err(Error::NotFound);
        };
        let read = match sent.reading {
            Reading::Done(read) => *read,
            Reading::Waiting | Reading::Failed => Read::default(),
        };
        let to = match &self.to.name {
            Some(name) => format!("{name} ({})", self.to.address),
            None => self.to.address.clone(),
        };
        let host = addresses.host();
        let contents = Letter {
            id: format!("{}@{host}", self.id.as_uuid()),
            from: Person {
                name: Some("Accordion Mail".to_owned()),
                address: format!("mailer-daemon@{host}"),
            },
            to: vec![Person {
                name: Some(sender.display_name),
                // Where they wrote from, so it goes with their message.
                address: read.from.first().map_or_else(
                    || format!("{}@{host}", sender.username),
                    |from| from.address.clone(),
                ),
            }],
            subject: match read.subject.is_empty() {
                true => "Your message wasn't delivered".to_owned(),
                false => format!("Re: {}", read.thread_subject),
            },
            answers: read.message_id.into_iter().collect(),
            text: format!(
                "Your message to {to} wasn't delivered.\n\n{}\n",
                self.reason
            ),
            automatic: true,
            ..Letter::default()
        }
        .write();
        put(store, self.id, self.sender, contents, None, finish).await
    }
}

/// Takes a delivery out of its queue.
pub(crate) type Finish = fn(&Transaction<'_>, MessageId) -> Result<(), Error>;

/// Keeps a message in `owner`'s Inbox, in place of the delivery `id`.
/// Refused as not found if that's gone.
async fn put(
    store: &Store,
    id: MessageId,
    owner: UserId,
    contents: Vec<u8>,
    read: Option<Read>,
    finish: Finish,
) -> Result<(), Error> {
    store
        .storage
        .store_for(
            owner,
            OWNER,
            // The message takes the delivery's ID, so it's never there
            // twice.
            &id.to_string(),
            &contents[..],
            move |tx, blob| {
                finish(tx, id)?;
                ensure_account(tx, owner)?;
                let insertion = Insert {
                    id,
                    thread: ThreadId::generate(),
                    blob,
                    received: None,
                };
                let modseq = insert(tx, owner, insertion)?;
                let inbox = BTreeSet::from([role_id(tx, owner, Role::Inbox)?]);
                arrange(tx, owner, id, &inbox, &BTreeSet::new())?;
                crate::rules::arrived(tx, owner, id, true)?;
                if let Some(read) = &read {
                    keep_details(tx, id, read)?;
                    threads::join(tx, owner, id, read, modseq)?;
                    crate::snooze::joined(tx, owner, id)?;
                }
                Ok::<_, Error>(())
            },
        )
        .await?;
    // One that came with what it says is ready for its rules now.
    store.ruled.notify_one();
    Ok(())
}

/// Takes a delivery out of the queue.
fn finish(tx: &Transaction<'_>, id: MessageId) -> Result<(), Error> {
    tx.query_row(
        "DELETE FROM mail_deliveries WHERE id = ?1 RETURNING 1",
        [id.as_uuid()],
        |_| Ok(()),
    )
    .optional()?
    .ok_or(Error::NotFound)
}

impl Store {
    /// Who the messages `owner` sent in a conversation haven't reached,
    /// after at least one try.
    pub async fn undelivered(
        &self,
        owner: UserId,
        thread: ThreadId,
    ) -> Result<Vec<Undelivered>, Error> {
        self.db
            .read(move |conn| {
                let days = |days: u32| format!("+{days} days");
                let mut found: Vec<Undelivered> = conn
                    .prepare_cached(
                        "SELECT d.message_id, d.name, d.address,
                                strftime('%Y-%m-%dT%H:%M:%fZ', d.queued_at, ?3), d.why = 'full'
                         FROM mail_messages m JOIN mail_deliveries d ON d.message_id = m.id
                         WHERE m.owner_id = ?1 AND m.thread_id = ?2 AND d.tries > 0",
                    )?
                    .query_map((owner.as_uuid(), thread.as_uuid(), days(KEPT_FOR)), |row| {
                        let full = row.get(4)?;
                        undelivered(row, if full { Waits::Full } else { Waits::Problem })
                    })?
                    .collect::<Result<_, _>>()?;
                let outside = conn
                    .prepare_cached(
                        "SELECT o.message_id, o.name, o.address,
                                strftime('%Y-%m-%dT%H:%M:%fZ', o.queued_at, ?3), o.why
                         FROM mail_messages m JOIN mail_outside o ON o.message_id = m.id
                         WHERE m.owner_id = ?1 AND m.thread_id = ?2 AND o.tries > 0",
                    )?
                    .query_map(
                        (owner.as_uuid(), thread.as_uuid(), days(outside::KEPT_FOR)),
                        |row| {
                            let why: Option<String> = row.get(4)?;
                            undelivered(row, outside::waits(why.as_deref()))
                        },
                    )?
                    .collect::<Result<Vec<_>, _>>()?;
                found.extend(outside);
                found.sort_by(|a, b| a.to.address.cmp(&b.to.address));
                Ok(found)
            })
            .await
    }
}

fn undelivered(row: &Row<'_>, waits: Waits) -> rusqlite::Result<Undelivered> {
    Ok(Undelivered {
        message: MessageId::from_uuid(row.get(0)?),
        to: Person {
            name: row.get(1)?,
            address: row.get(2)?,
        },
        until: row.get(3)?,
        waits,
    })
}
