//! Sending messages to people on other servers.
//!
//! Each address a message goes to outside has a row in `mail_outside` from
//! the moment it's sent. Those at one domain go together ([`crate::smtp`]),
//! signed with the key of the domain they're from. A row goes when the
//! other server takes the message. A crash just before that sends it again:
//! SMTP can't rule out twice, so it's twice rather than never.
//!
//! A server that can't take a message now gets it again, less and less
//! often, for [`KEPT_FOR`]. When it never works, or the server refuses, the
//! sender gets a message that says why.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use accordion_core::db::rusqlite::{OptionalExtension, Transaction};
use accordion_core::identity::Identity;
use accordion_core::sql_now;
use accordion_core::storage::ContentHash;
use accordion_module::{Internet, Services, Stopping};
use accordion_types::{MessageId, UserId};
use tokio::task::JoinSet;

use crate::addresses::Addresses;
use crate::compose::without_bcc;
use crate::domains;
use crate::linked::{self, LinkedId};
use crate::message::Person;
use crate::queue::{Undeliverable, Waits};
use crate::relay;
use crate::sign::with_whole_lines;
use crate::smtp;
use crate::smtp::{Outcome, Parcel, Reason};
use crate::store::{Error, Store, hash_from};

/// How long a message is tried for, in days. Other servers are down for a
/// weekend now and then.
pub(crate) const KEPT_FOR: u32 = 4;

/// How long to wait when the queue itself can't be read.
const RETRY: Duration = Duration::from_secs(30);

/// The longest pause before looking again, since a computer that slept
/// doesn't count the time.
const LONGEST: Duration = Duration::from_secs(10 * 60);

/// How many minutes after each try the next one comes. The last goes on.
/// Many servers make the first try wait, and take the second.
const WAITS: [u32; 7] = [2, 10, 30, 60, 120, 240, 480];

/// How many domains are sent to at once. Each can hold a whole message in
/// memory.
const AT_ONCE: usize = 8;

/// How long sending goes on once the server stops. What isn't done by then
/// is sent when it starts again.
const FINISH: Duration = Duration::from_secs(5);

/// The most rows looked at in one go.
const MAX_DUE: i64 = 1000;

pub(crate) struct Outside {
    store: Store,
    identity: Identity,
    addresses: Addresses,
    internet: Arc<dyn Internet>,
}

/// A message for everyone it's for at one domain.
struct Trip {
    message: MessageId,
    owner: UserId,
    hash: ContentHash,
    from: String,
    domain: String,
    /// The account elsewhere it goes through, for mail from its address.
    linked: Option<LinkedId>,
    stops: Vec<Stop>,
}

/// One address it goes to.
struct Stop {
    id: MessageId,
    to: Person,
    tries: u32,
    /// Whether it's been tried for long enough.
    late: bool,
}

impl Outside {
    pub(crate) fn new(store: Store, services: &Services, addresses: Addresses) -> Self {
        Self {
            store,
            identity: services.identity.clone(),
            addresses,
            internet: services.internet.clone(),
        }
    }

    /// Sends messages until Mail stops.
    pub(crate) async fn run(self, stopping: Stopping) {
        let outside = Arc::new(self);
        let mut stopping = std::pin::pin!(stopping.wait());
        // One slow server keeps nobody else waiting, so each trip is a task
        // of its own, and `going` has the rows that are out with one.
        let mut trips: JoinSet<Vec<MessageId>> = JoinSet::new();
        let mut going: HashSet<MessageId> = HashSet::new();
        loop {
            let mut pause = LONGEST;
            match outside.due(&going).await {
                Ok(due) => {
                    for trip in due {
                        if trips.len() >= AT_ONCE {
                            break;
                        }
                        going.extend(trip.stops.iter().map(|stop| stop.id));
                        let outside = Arc::clone(&outside);
                        trips.spawn(async move { outside.go(trip).await });
                    }
                    if trips.len() < AT_ONCE {
                        pause = outside.next(&going).await.unwrap_or(RETRY);
                    }
                }
                Err(err) => {
                    tracing::warn!(%err, "couldn't look for messages to send");
                    pause = RETRY;
                }
            }
            tokio::select! {
                () = outside.store.leaving.notified() => {}
                () = tokio::time::sleep(pause) => {}
                Some(done) = trips.join_next() => match done {
                    Ok(stops) => {
                        for stop in stops {
                            going.remove(&stop);
                        }
                    }
                    Err(err) => {
                        // Which rows it had isn't known, so all of them are
                        // looked at again once the others are done.
                        tracing::error!(%err, "sending a message stopped short");
                        while trips.join_next().await.is_some() {}
                        going.clear();
                        tokio::time::sleep(RETRY).await;
                    }
                },
                () = &mut stopping => break,
            }
        }
        let rest = async { while trips.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(FINISH, rest).await;
    }

    /// What's due, apart from `going`, with everyone at one domain
    /// together.
    async fn due(&self, going: &HashSet<MessageId>) -> Result<Vec<Trip>, Error> {
        let rows = self
            .store
            .db
            .read(|conn| {
                conn.prepare_cached(
                    "SELECT o.id, o.message_id, m.owner_id, m.blob, o.sender, o.domain, o.name,
                            o.address, o.tries,
                            o.queued_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1), o.linked_id
                     FROM mail_outside o JOIN mail_messages m ON m.id = o.message_id
                     WHERE o.next_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                     ORDER BY o.next_at LIMIT ?2",
                )?
                .query_map((format!("-{KEPT_FOR} days"), MAX_DUE), |row| {
                    Ok((
                        Trip {
                            message: MessageId::from_uuid(row.get(1)?),
                            owner: UserId::from_uuid(row.get(2)?),
                            hash: hash_from(row, 3)?,
                            from: row.get(4)?,
                            domain: row.get(5)?,
                            linked: row
                                .get::<_, Option<uuid::Uuid>>(10)?
                                .map(LinkedId::from_uuid),
                            stops: Vec::new(),
                        },
                        Stop {
                            id: MessageId::from_uuid(row.get(0)?),
                            to: Person {
                                name: row.get(6)?,
                                address: row.get(7)?,
                            },
                            tries: row.get(8)?,
                            late: row.get(9)?,
                        },
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(Error::from)
            })
            .await?;
        let mut trips: Vec<Trip> = Vec::new();
        let mut known: BTreeMap<(MessageId, String), usize> = BTreeMap::new();
        for (trip, stop) in rows {
            if going.contains(&stop.id) {
                continue;
            }
            // Through an account, everyone goes at once, so its Sent folder
            // has one copy.
            let together = match trip.linked {
                Some(linked) => format!("account {linked}"),
                None => trip.domain.clone(),
            };
            let at = *known.entry((trip.message, together)).or_insert_with(|| {
                trips.push(trip);
                trips.len() - 1
            });
            trips[at].stops.push(stop);
        }
        Ok(trips)
    }

    /// How long until the next is due.
    async fn next(&self, going: &HashSet<MessageId>) -> Result<Duration, Error> {
        // Those out on a trip are due already, and looked at again when it
        // ends.
        let waiting = i64::try_from(going.len()).unwrap_or(i64::MAX);
        let next: Option<f64> = self
            .store
            .db
            .read(move |conn| {
                conn.prepare_cached(
                    "SELECT (julianday(next_at) - julianday('now')) * 86400 FROM mail_outside
                     ORDER BY next_at LIMIT 1 OFFSET ?1",
                )?
                .query_row([waiting], |row| row.get(0))
                .optional()
                .map_err(Error::from)
            })
            .await?;
        Ok(next.map_or(LONGEST, |seconds| {
            Duration::from_secs_f64(seconds.clamp(0.1, LONGEST.as_secs_f64()))
        }))
    }

    /// Sends a message to one domain, and notes how it went. Returns the
    /// rows it had.
    async fn go(&self, trip: Trip) -> Vec<MessageId> {
        let outcomes = match self.send(&trip).await {
            Ok(outcomes) => outcomes,
            // Its sender deleted it for good a moment ago.
            Err(Error::NotFound) => Vec::new(),
            Err(err) => {
                tracing::warn!(%err, message = %trip.message, "couldn't send a message");
                vec![Outcome::Later(Reason::Unreachable); trip.stops.len()]
            }
        };
        for (stop, outcome) in trip.stops.iter().zip(outcomes) {
            if let Err(err) = self.settle(&trip, stop, outcome).await {
                tracing::warn!(%err, message = %trip.message, "couldn't note how sending went");
            }
        }
        trip.stops.iter().map(|stop| stop.id).collect()
    }

    async fn send(&self, trip: &Trip) -> Result<Vec<Outcome>, Error> {
        if let Some(linked) = trip.linked {
            return self.send_through(trip, linked).await;
        }
        let all = |outcome| Ok(vec![outcome; trip.stops.len()]);
        let from_domain = trip.from.rsplit_once('@').map_or("", |(_, domain)| domain);
        let (Some(domain), Some(hello)) = (
            domains::find(&self.store.db, from_domain).await?,
            self.addresses.sender(),
        ) else {
            return all(Outcome::Refused(Reason::Said(REMOVED.to_owned())));
        };
        let contents = with_whole_lines(&without_bcc(&self.store.contents(trip.hash).await?));
        let signed = match domain.key.sign(&domain.name, &contents) {
            Ok(signed) => signed,
            Err(err) => {
                tracing::error!(%err, domain = %domain.name, "couldn't sign a message");
                return all(Outcome::Later(Reason::Unreachable));
            }
        };
        let to: Vec<String> = trip
            .stops
            .iter()
            .map(|stop| plain(&stop.to.address, &trip.domain))
            .collect();
        let parcel = Parcel {
            hello: &hello,
            from: &trip.from,
            domain: &trip.domain,
            to: &to,
            message: &signed,
        };
        let sent = relay::send(
            &self.store.db,
            self.internet.as_ref(),
            &domain.name,
            &parcel,
        )
        .await?;
        if sent.report.outcomes.contains(&Outcome::Taken) {
            sent_now(&self.store, &domain.name).await?;
        }
        Ok(sent.report.outcomes)
    }

    /// Sends a message through the account elsewhere it's from, which signs
    /// it, then adds it to the account's Sent folder if the account doesn't.
    async fn send_through(&self, trip: &Trip, linked: LinkedId) -> Result<Vec<Outcome>, Error> {
        let all = |outcome| Ok(vec![outcome; trip.stops.len()]);
        let Some(account) = self.store.account(trip.owner, linked).await? else {
            return all(Outcome::Refused(Reason::Said(REMOVED.to_owned())));
        };
        let contents = with_whole_lines(&without_bcc(&self.store.contents(trip.hash).await?));
        let to: Vec<String> = trip
            .stops
            .iter()
            .map(|stop| plain(&stop.to.address, &trip.domain))
            .collect();
        let hello = self.addresses.host();
        let parcel = Parcel {
            hello: &hello,
            from: &trip.from,
            domain: &trip.domain,
            to: &to,
            message: &contents,
        };
        let report = smtp::submit(self.internet.as_ref(), &parcel, &account.relay()).await;
        if report.outcomes.contains(&Outcome::Taken) {
            linked::file_sent(self.internet.as_ref(), &account, &contents).await;
        }
        Ok(report.outcomes)
    }

    /// Notes what became of a message for one address.
    async fn settle(&self, trip: &Trip, stop: &Stop, outcome: Outcome) -> Result<(), Error> {
        let (reason, for_good) = match outcome {
            Outcome::Taken => {
                let id = stop.id;
                self.store
                    .db
                    .write(move |tx| match finish(tx, id) {
                        // Its sender deleted it for good meanwhile.
                        Err(Error::NotFound) => Ok(()),
                        other => other,
                    })
                    .await?;
                if stop.tries > 0 {
                    // The sender's page said it was waiting.
                    self.store.tell(trip.owner);
                }
                return Ok(());
            }
            Outcome::Refused(reason) => (reason, true),
            Outcome::Later(reason) => (reason, stop.late),
        };
        if for_good {
            let failed = Undeliverable {
                id: stop.id,
                message: trip.message,
                sender: trip.owner,
                to: &stop.to,
                reason: in_words(&reason, &trip.domain),
            };
            let (identity, addresses) = (&self.identity, &self.addresses);
            match failed.tell(&self.store, identity, addresses, finish).await {
                Ok(()) => {
                    self.store.unread.notify_one();
                    self.store.tell(trip.owner);
                    return Ok(());
                }
                Err(Error::NotFound) => return Ok(()),
                // Such as when the sender's storage is full.
                Err(err) => {
                    tracing::warn!(%err, message = %trip.message, "couldn't tell a sender their message didn't arrive");
                }
            }
        }
        self.wait(trip, stop, &reason).await
    }

    /// Leaves one address for later.
    async fn wait(&self, trip: &Trip, stop: &Stop, reason: &Reason) -> Result<(), Error> {
        let (id, why) = (stop.id, reason.keep());
        let minutes = WAITS[WAITS.len().min(stop.tries as usize + 1) - 1];
        self.store
            .db
            .write(move |tx| {
                tx.execute(
                    "UPDATE mail_outside SET tries = tries + 1, why = ?2,
                         next_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?3)
                     WHERE id = ?1",
                    (id.as_uuid(), why, format!("+{minutes} minutes")),
                )
            })
            .await
            .map_err(Error::from)?;
        self.store.tell(trip.owner);
        Ok(())
    }
}

/// What a message from a domain that's gone is refused with.
const REMOVED: &str = "removed";

/// Notes that a server took a message from `domain`.
pub(crate) async fn sent_now(store: &Store, domain: &str) -> Result<(), Error> {
    let domain = domain.to_owned();
    store
        .db
        .write(move |tx| {
            tx.execute(
                concat!(
                    "UPDATE mail_domains SET last_sent_at = ",
                    sql_now!(),
                    " WHERE name = ?1"
                ),
                [domain],
            )
        })
        .await
        .map_err(Error::from)?;
    Ok(())
}

/// An address with its domain as DNS has it.
pub(crate) fn plain(address: &str, domain: &str) -> String {
    let name = address.rsplit_once('@').map_or(address, |(name, _)| name);
    format!("{name}@{domain}")
}

/// Why a message didn't arrive, and what its sender can do.
pub(crate) fn in_words(reason: &Reason, domain: &str) -> String {
    match reason {
        Reason::NoServer => {
            format!("There's no mail server for {domain}. Check the address, then send it again.")
        }
        Reason::Unreachable => format!(
            "Accordion couldn't reach the mail server for {domain} for {KEPT_FOR} days. Try \
             again later, or reach them another way."
        ),
        Reason::TooLarge(most) => format!(
            "Their mail server takes messages up to {} MB. Share large files from Drive \
             instead.",
            most / 1_000_000
        ),
        Reason::Said(said) if said == REMOVED => {
            "The domain you sent it from isn't on this server any more. Send it again from your \
             new address."
                .to_owned()
        }
        Reason::Said(said) => format!("Their mail server said:\n\n{said}"),
        Reason::Insecure => format!(
            "{domain} asks for mail to come only over encryption it can check, and its mail \
             servers' didn't pass for {KEPT_FOR} days. Reach them another way, or ask them to \
             check their mail server's certificate."
        ),
        Reason::Relay(_) => format!(
            "The relay this server sends mail through didn't take it for {KEPT_FOR} days. Ask \
             your admin to check Mail in Settings."
        ),
    }
}

/// Why a message waits, from how the queue keeps it.
pub(crate) fn waits(why: Option<&str>) -> Waits {
    match why.map(Reason::parse) {
        Some(Reason::Said(said)) => Waits::Said(said),
        Some(Reason::Insecure) => Waits::Insecure,
        Some(Reason::Relay(_)) => Waits::Relay,
        _ => Waits::Unreachable,
    }
}

/// Takes an address out of the queue.
fn finish(tx: &Transaction<'_>, id: MessageId) -> Result<(), Error> {
    tx.query_row(
        "DELETE FROM mail_outside WHERE id = ?1 RETURNING 1",
        [id.as_uuid()],
        |_| Ok(()),
    )
    .optional()?
    .ok_or(Error::NotFound)
}
