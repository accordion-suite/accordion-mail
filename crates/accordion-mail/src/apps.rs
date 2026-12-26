//! Mail apps, such as Thunderbird and phones' own (decision 44): the
//! server's side of each connection, whose IMAP `mail-imap` speaks in the
//! sandbox ([`crate::imap_in`]).
//!
//! The server listens on port 993 on the home network, encrypts each
//! connection with its own certificate, and hands it here. Connections for
//! sending, on ports 465 and 587, come here too, and go on to
//! [`crate::submission`]. This passes
//! bytes between the mail app and `mail-imap`, and answers its questions
//! ([`crate::imap_frames`]): it checks mail app passwords, decides what the
//! person may see, and makes every change.
//!
//! Mail apps know messages by UIDs, which never change in a folder. What
//! leaves a folder is remembered with the modseq it left at, so an app
//! coming back hears about it (QRESYNC).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use accordion_core::db::Migration;
use accordion_core::db::rusqlite::{self, Connection, OptionalExtension};
use accordion_core::identity::{AppPasswordUse, Identity, User};
use accordion_core::storage;
use accordion_core::thumbnails::Thumbnails;
use accordion_module::internet::{AppService, AppVisit, Connection as AppConnection};
use accordion_module::{Internet, Services, Stopping};
use accordion_types::{MailboxId, MessageId, ThreadId, UserId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{Semaphore, broadcast, mpsc};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::addresses::{Addresses, Destination};
use crate::api::MailState;
use crate::frames::head;
use crate::imap_frames::{
    ALL_FLAGS, ANSWERED, Ask, Changes, DELETED, DRAFT, Entry, FLAGGED, FORWARDED, Field, Folder,
    FromImap, Hello, Opened, Reply, SEEN, ToImap,
};
use crate::imap_in;
use crate::message::MAX_MESSAGE;
use crate::rules::exact;
use crate::store::{
    Error, Flag, Insert, Role, Store, arrange, ensure_account, erase, insert, next_modseq,
    role_from, set_flag, touch,
};

pub(crate) const MIGRATION: Migration = Migration {
    version: 23,
    name: "Remember what leaves each folder, for mail apps",
    sql: "
        -- A message that left a folder: its UID there, and the account's
        -- modseq when it left.
        CREATE TABLE mail_vanished (
            mailbox_id BLOB NOT NULL REFERENCES mail_mailboxes (id) ON DELETE CASCADE,
            uid INTEGER NOT NULL,
            modseq INTEGER NOT NULL,
            PRIMARY KEY (mailbox_id, uid)
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX mail_vanished_since ON mail_vanished (mailbox_id, modseq);

        -- Every way a message leaves a folder, including when it's deleted,
        -- counts as a change. A folder that's deleted remembers nothing.
        CREATE TRIGGER mail_placement_gone AFTER DELETE ON mail_placements BEGIN
            UPDATE mail_accounts SET modseq = modseq + 1
            WHERE owner_id = (SELECT owner_id FROM mail_mailboxes WHERE id = old.mailbox_id);
            INSERT INTO mail_vanished (mailbox_id, uid, modseq)
            SELECT b.id, old.uid, a.modseq
            FROM mail_mailboxes b JOIN mail_accounts a ON a.owner_id = b.owner_id
            WHERE b.id = old.mailbox_id;
        END;
    ",
};

pub(crate) const DELETED_MIGRATION: Migration = Migration {
    version: 24,
    name: "Let mail apps mark messages deleted in a folder",
    sql: "
        -- Marked by a mail app to leave this folder at its next EXPUNGE.
        ALTER TABLE mail_placements
            ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1));
    ",
};

/// How many mail app connections the server takes at once, and from one
/// address. A phone keeps a few open, one for each folder it watches.
const MAX_SESSIONS: usize = 200;
const MAX_FROM_ONE: u32 = 30;

/// The longest a connection lasts. Mail apps connect again.
const SESSION_TIME: Duration = Duration::from_secs(12 * 60 * 60);

/// How long a mail app can be quiet. IMAP says at least 30 minutes, and
/// apps waiting for new mail (IDLE) say something every 29.
const QUIET: Duration = Duration::from_secs(31 * 60);

/// How often a signed-in connection checks that its password still works,
/// so deleting one ends the apps that use it.
const RECHECK: Duration = Duration::from_secs(5 * 60);

/// Wrong passwords from one address: each answer waits this long, and
/// past `MAX_WRONG` in `WRONG_FOR`, none is checked until it's over.
const WRONG_WAIT: Duration = Duration::from_secs(2);
const MAX_WRONG: u32 = 20;
const WRONG_FOR: Duration = Duration::from_secs(60 * 60);

/// The most UIDs one question can name.
const MAX_UIDS: usize = 100_000;

/// Takes mail apps' connections while Mail is on.
pub(crate) struct Apps {
    shared: Arc<Shared>,
    internet: Arc<dyn Internet>,
    visits: mpsc::Receiver<AppVisit>,
    sender: mpsc::Sender<AppVisit>,
}

/// What every connection needs.
pub(crate) struct Shared {
    store: Store,
    addresses: Addresses,
    identity: Identity,
    thumbnails: Thumbnails,
    /// For sending, as the web does.
    pub(crate) state: MailState,
    /// Wrong passwords by address: how many, since when.
    wrong: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl Apps {
    pub(crate) fn new(state: MailState, services: &Services) -> Self {
        let (sender, visits) = mpsc::channel(MAX_SESSIONS);
        Self {
            shared: Arc::new(Shared {
                store: state.store.clone(),
                addresses: state.addresses.clone(),
                identity: services.identity.clone(),
                thumbnails: services.thumbnails.clone(),
                state,
                wrong: Mutex::default(),
            }),
            internet: services.internet.clone(),
            visits,
            sender,
        }
    }

    /// Takes connections until Mail stops.
    pub(crate) async fn run(mut self, stopping: Stopping) {
        self.internet.serve_apps(Some(self.sender.clone()));
        let sessions = Arc::new(Semaphore::new(MAX_SESSIONS));
        let busy: Arc<Mutex<HashMap<IpAddr, u32>>> = Arc::default();
        let mut running = JoinSet::new();
        let mut stopping = std::pin::pin!(stopping.wait());
        loop {
            let visit = tokio::select! {
                visit = self.visits.recv() => visit,
                Some(_) = running.join_next(), if !running.is_empty() => continue,
                () = &mut stopping => None,
            };
            let Some(visit) = visit else { break };
            let ip = visit.from.ip();
            let from_one = {
                let mut busy = busy.lock().unwrap_or_else(PoisonError::into_inner);
                let count = busy.entry(ip).or_default();
                *count += 1;
                *count
            };
            let permit = sessions.clone().try_acquire_owned().ok();
            let (shared, busy) = (self.shared.clone(), busy.clone());
            running.spawn(async move {
                let service = visit.service;
                match (permit, service) {
                    (Some(_permit), AppService::Imap) if from_one <= MAX_FROM_ONE => {
                        shared.serve(visit).await;
                    }
                    (Some(_permit), AppService::Submission) if from_one <= MAX_FROM_ONE => {
                        shared.submit(visit).await;
                    }
                    (_, AppService::Imap) => {
                        let mut stream = visit.stream;
                        let _ = stream
                            .write_all(b"* BYE Too busy, try again later\r\n")
                            .await;
                    }
                    (_, AppService::Submission) => {
                        let mut stream = visit.stream;
                        let _ = stream
                            .write_all(b"421 4.7.0 Too busy, try again later\r\n")
                            .await;
                    }
                }
                let mut busy = busy.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(count) = busy.get_mut(&ip) {
                    *count -= 1;
                    if *count == 0 {
                        busy.remove(&ip);
                    }
                }
            });
        }
        self.internet.serve_apps(None);
        running.abort_all();
    }
}

/// Who signed in on a connection.
pub(crate) struct Signed {
    owner: UserId,
    username: String,
    password: String,
    pub(crate) user: User,
}

impl Shared {
    async fn serve(self: Arc<Self>, visit: AppVisit) {
        let ip = visit.from.ip();
        let hello = Hello {
            sign_in: visit.encrypted.is_some() || ip.is_loopback(),
            host: self.greeting_host(),
        };
        let Ok((ours, theirs)) = UnixStream::pair() else {
            return;
        };
        let theirs = match theirs.into_std().and_then(|theirs| {
            theirs.set_nonblocking(false)?;
            Ok(OwnedFd::from(theirs))
        }) {
            Ok(theirs) => theirs,
            Err(err) => {
                tracing::warn!(%err, "couldn't start a mail app's connection");
                return;
            }
        };
        let sandbox = self
            .thumbnails
            .run_connected(&[imap_in::COMMAND], theirs, SESSION_TIME);
        let talk = tokio::time::timeout(SESSION_TIME, self.talk(ours, visit.stream, hello, ip));
        let (ran, _) = tokio::join!(sandbox, talk);
        if let Err(err) = ran {
            tracing::debug!(%err, %ip, "a mail app's connection stopped");
        }
    }

    /// Passes everything between the mail app and `mail-imap`, until
    /// either hangs up.
    async fn talk(
        &self,
        ours: UnixStream,
        mut stream: Box<dyn AppConnection>,
        hello: Hello,
        ip: IpAddr,
    ) {
        let (mut from_imap, mut to_imap) = ours.into_split();
        // Frames are read on their own, so reading one is never cut short.
        let (frames, mut incoming) = mpsc::channel(4);
        let reading = tokio::spawn(async move {
            loop {
                let mut first = [0; 5];
                if from_imap.read_exact(&mut first).await.is_err() {
                    return;
                }
                let Ok((kind, length)) = head(first) else {
                    return;
                };
                let mut contents = vec![0; length];
                if from_imap.read_exact(&mut contents).await.is_err() {
                    return;
                }
                let Ok(frame) = FromImap::decode(kind, contents) else {
                    return;
                };
                if frames.send(frame).await.is_err() {
                    return;
                }
            }
        });
        let _stop_reading = AbortOnDrop(reading);
        if to_imap
            .write_all(&ToImap::Hello(hello).encode())
            .await
            .is_err()
        {
            return;
        }
        let mut changes = self.store.changes.subscribe();
        let mut signed: Option<Signed> = None;
        // Whether `mail-imap` was told of a change it hasn't asked about.
        let mut told = false;
        let mut recheck = tokio::time::interval(RECHECK);
        recheck.reset();
        let mut buffer = vec![0; 64 * 1024];
        let mut open = true;
        loop {
            let frame = tokio::select! {
                frame = incoming.recv() => frame,
                read = tokio::time::timeout(QUIET, stream.read(&mut buffer)), if open => {
                    let frame = match read {
                        Ok(Ok(0)) | Ok(Err(_)) => {
                            open = false;
                            ToImap::Closed
                        }
                        Ok(Ok(count)) => ToImap::Data(buffer[..count].to_vec()),
                        Err(_) => {
                            let _ = stream.write_all(b"* BYE Too quiet, so hanging up\r\n").await;
                            return;
                        }
                    };
                    if to_imap.write_all(&frame.encode()).await.is_err() {
                        return;
                    }
                    continue;
                }
                changed = changes.recv(), if signed.is_some() => {
                    let ours = match changed {
                        Ok(owner) => signed.as_ref().is_some_and(|signed| signed.owner == owner),
                        Err(broadcast::error::RecvError::Lagged(_)) => true,
                        Err(broadcast::error::RecvError::Closed) => return,
                    };
                    if ours && !told {
                        told = true;
                        if to_imap.write_all(&ToImap::Changed.encode()).await.is_err() {
                            return;
                        }
                    }
                    continue;
                }
                _ = recheck.tick(), if signed.is_some() => {
                    let Some(signed) = &signed else { continue };
                    let works = self
                        .identity
                        .check_app_password(&signed.username, &signed.password, AppPasswordUse::Mail)
                        .await;
                    if matches!(works, Ok(None)) {
                        return;
                    }
                    continue;
                }
            };
            let Some(frame) = frame else { return };
            // A message an app saves comes with its question.
            let (frame, upload) = match frame {
                FromImap::AskWith(ask, bytes) => (FromImap::Ask(ask), bytes),
                other => (other, Vec::new()),
            };
            let (reply, bytes) = match frame {
                FromImap::AskWith(..) => return,
                FromImap::Send(bytes) => {
                    let sent = async {
                        stream.write_all(&bytes).await?;
                        stream.flush().await
                    };
                    if sent.await.is_err() {
                        open = false;
                    }
                    continue;
                }
                FromImap::Ask(Ask::SignIn { username, password }) => {
                    match self.sign_in(&username, &password, ip).await {
                        Some(new) => {
                            let reply = Reply::SignedIn {
                                username: new.username.clone(),
                            };
                            signed = Some(new);
                            (reply, Vec::new())
                        }
                        None => (
                            Reply::No {
                                text: "That username or mail app password isn't right.".into(),
                            },
                            Vec::new(),
                        ),
                    }
                }
                FromImap::Ask(ask) => {
                    let Some(signed) = &signed else { return };
                    if matches!(ask, Ask::Since { .. }) {
                        told = false;
                    }
                    match self.answer(signed.owner, ask, upload).await {
                        Ok(answer) => answer,
                        Err(err) => {
                            tracing::debug!(%err, "a mail app's question failed");
                            (
                                Reply::No {
                                    text: no_text(&err),
                                },
                                Vec::new(),
                            )
                        }
                    }
                }
            };
            if to_imap
                .write_all(&ToImap::Answer(reply, bytes).encode())
                .await
                .is_err()
            {
                return;
            }
        }
    }

    /// The name the server greets apps with.
    pub(crate) fn greeting_host(&self) -> String {
        self.addresses
            .server_name()
            .unwrap_or_else(|| self.addresses.host())
    }

    /// Checks a mail app password, slowing down an address that keeps
    /// getting it wrong. IMAP and sending count wrong ones together.
    pub(crate) async fn sign_in(
        &self,
        username: &str,
        password: &str,
        ip: IpAddr,
    ) -> Option<Signed> {
        let blocked = {
            let mut wrong = self.wrong.lock().unwrap_or_else(PoisonError::into_inner);
            wrong.retain(|_, (_, since)| since.elapsed() < WRONG_FOR);
            wrong.get(&ip).is_some_and(|(count, _)| *count >= MAX_WRONG)
        };
        let found = match blocked {
            true => None,
            false => self.check(username, password).await,
        };
        if found.is_none() {
            let count = {
                let mut wrong = self.wrong.lock().unwrap_or_else(PoisonError::into_inner);
                let entry = wrong.entry(ip).or_insert((0, Instant::now()));
                entry.0 += 1;
                entry.0
            };
            if count == MAX_WRONG {
                tracing::warn!(%ip, "a mail app got its password wrong {MAX_WRONG} times, so signing in from there stops for an hour");
            }
            tokio::time::sleep(WRONG_WAIT).await;
        }
        found
    }

    /// Who `username`, or an address of theirs, is, if `password` is one
    /// of their mail app passwords.
    async fn check(&self, username: &str, password: &str) -> Option<Signed> {
        let username = username.trim();
        let username = match username.contains('@') {
            false => username.to_owned(),
            true => {
                let directory = self.addresses.directory().await.ok()?;
                let Destination::Local(local) = directory.find(username) else {
                    return None;
                };
                directory.user(local.id)?.username
            }
        };
        let using = self
            .identity
            .check_app_password(&username, password, AppPasswordUse::Mail)
            .await
            .ok()??;
        let owner = using.user.id;
        self.store
            .db
            .write(move |tx| ensure_account(tx, owner))
            .await
            .ok()?;
        Some(Signed {
            owner,
            username: using.user.username.clone(),
            password: password.to_owned(),
            user: using.user,
        })
    }

    async fn answer(
        &self,
        owner: UserId,
        ask: Ask,
        upload: Vec<u8>,
    ) -> Result<(Reply, Vec<u8>), Error> {
        let reply = match ask {
            // Answered in `talk`.
            Ask::SignIn { .. } => return Err(Error::NotFound),
            Ask::Folders => {
                let folders = self.store.db.read(move |conn| folders(conn, owner)).await?;
                Reply::Folders { folders }
            }
            Ask::Status { folder } => {
                self.store
                    .db
                    .read(move |conn| status(conn, owner, folder))
                    .await?
            }
            Ask::Open { folder } => Reply::Opened(
                self.store
                    .db
                    .read(move |conn| open(conn, owner, folder))
                    .await?,
            ),
            Ask::Since {
                folder,
                modseq,
                uid_next,
            } => Reply::Changes(
                self.store
                    .db
                    .read(move |conn| since(conn, owner, folder, modseq, uid_next))
                    .await?,
            ),
            Ask::Facts { folder, uids } => {
                check_uids(&uids)?;
                let facts = self
                    .store
                    .db
                    .read(move |conn| facts(conn, owner, folder, &uids))
                    .await?;
                Reply::Facts { facts }
            }
            Ask::Contents {
                folder,
                uid,
                header_only,
            } => return self.contents(owner, folder, uid, header_only).await,
            Ask::Flags {
                folder,
                uids,
                add,
                remove,
                unchanged_since,
            } => {
                check_uids(&uids)?;
                let (changed, modified) = self
                    .store
                    .db
                    .write(move |tx| flag(tx, owner, folder, &uids, add, remove, unchanged_since))
                    .await?;
                if !changed.is_empty() {
                    self.store.tell(owner);
                }
                Reply::Flagged { changed, modified }
            }
            Ask::Search {
                folder,
                field,
                text,
            } => {
                let uids = self.search(owner, folder, field, &text).await?;
                Reply::Uids { uids }
            }
            Ask::Move {
                from,
                uids,
                to,
                copy,
            } => {
                check_uids(&uids)?;
                let moved = self
                    .store
                    .db
                    .write(move |tx| move_messages(tx, owner, from, &uids, to, copy))
                    .await?;
                self.store.tell(owner);
                // As Report spam and Not spam do on the web.
                for (ids, spam) in [(moved.spam, true), (moved.good, false)] {
                    if let Err(err) = crate::spam::learn(&self.store.db, owner, ids, spam).await {
                        tracing::warn!(%err, "couldn't teach the spam filter");
                    }
                }
                moved.reply
            }
            Ask::Expunge { folder, uids } => {
                if let Some(uids) = &uids {
                    check_uids(uids)?;
                }
                let gone = self
                    .store
                    .db
                    .write(move |tx| expunge(tx, owner, folder, uids.as_deref()))
                    .await?;
                if !gone.is_empty() {
                    self.store.tell(owner);
                }
                Reply::Expunged { gone }
            }
            Ask::Append {
                folder,
                flags,
                date,
                message_id,
            } => {
                self.append(owner, folder, flags, date, message_id, upload)
                    .await?
            }
            Ask::Create { name } => match self.store.make_label(owner, &name).await {
                Ok(_) => Reply::Done,
                Err(err) => refused(&err)?,
            },
            Ask::Rename { folder, name } => {
                let id = MailboxId::from_uuid(folder);
                self.store
                    .db
                    .read(move |conn| mailbox(conn, owner, folder))
                    .await?;
                match self.store.rename_label(owner, id, &name).await {
                    Ok(()) => Reply::Done,
                    Err(err) => refused(&err)?,
                }
            }
            Ask::Delete { folder } => {
                let id = MailboxId::from_uuid(folder);
                let nested = self
                    .store
                    .db
                    .read(move |conn| has_nested(conn, owner, folder))
                    .await?;
                if nested {
                    return Ok((
                        no("[INUSE] Delete or move the folders inside it first."),
                        Vec::new(),
                    ));
                }
                match self.store.delete_label(owner, id).await {
                    Ok(()) => Reply::Done,
                    Err(err) => refused(&err)?,
                }
            }
        };
        Ok((reply, Vec::new()))
    }

    /// Keeps a message a mail app saves, such as a draft or its copy of
    /// one it sent. Mail keeps its own copy of what it sends, so a copy
    /// saved to Sent that matches one sent in the last day is dropped.
    async fn append(
        &self,
        owner: UserId,
        folder: Uuid,
        flags: u8,
        date: Option<i64>,
        message_id: Option<String>,
        bytes: Vec<u8>,
    ) -> Result<Reply, Error> {
        let (uid_validity, role) = self
            .store
            .db
            .read(move |conn| {
                let (uid_validity, _) = mailbox(conn, owner, folder)?;
                Ok::<_, Error>((uid_validity, role_of(conn, folder)?))
            })
            .await?;
        if role == Some(Role::Snoozed) {
            return Ok(no("[CANNOT] Snooze messages in Accordion Mail on the web."));
        }
        if bytes.is_empty() {
            return Ok(no("That message is empty."));
        }
        if role == Some(Role::Sent)
            && let Some(message_id) = message_id
        {
            let had = self
                .store
                .db
                .read(move |conn| sent_already(conn, folder, &message_id))
                .await?;
            if let Some(uid) = had {
                return Ok(Reply::Appended { uid_validity, uid });
            }
        }
        let received = date
            .and_then(|seconds| u64::try_from(seconds).ok())
            .map(|seconds| std::time::UNIX_EPOCH + Duration::from_secs(seconds));
        let id = MessageId::generate();
        let kept = self
            .store
            .storage
            .store_for(
                owner,
                crate::OWNER,
                &id.to_string(),
                // One byte more than fits, to tell when it's too large.
                (&bytes[..]).take(MAX_MESSAGE + 1),
                move |tx, blob| {
                    if blob.size > MAX_MESSAGE {
                        return Err(Error::TooLarge);
                    }
                    mailbox(tx, owner, folder)?;
                    let insertion = Insert {
                        id,
                        thread: ThreadId::generate(),
                        blob,
                        received,
                    };
                    insert(tx, owner, insertion)?;
                    for (bit, flag) in [
                        (SEEN, Flag::Seen),
                        (FLAGGED, Flag::Starred),
                        (ANSWERED, Flag::Answered),
                        (FORWARDED, Flag::Forwarded),
                    ] {
                        if flags & bit != 0 {
                            set_flag(tx, id, flag, true)?;
                        }
                    }
                    if flags & DRAFT != 0 || role == Some(Role::Drafts) {
                        set_flag(tx, id, Flag::Draft, true)?;
                    }
                    let into = BTreeSet::from([MailboxId::from_uuid(folder)]);
                    arrange(tx, owner, id, &into, &BTreeSet::new())?;
                    Ok(tx
                        .prepare_cached(
                            "SELECT uid FROM mail_placements WHERE mailbox_id = ?1 AND message_id = ?2",
                        )?
                        .query_row((folder, id.as_uuid()), |row| row.get::<_, u32>(0))?)
                },
            )
            .await;
        let uid = match kept {
            Ok(uid) => uid,
            Err(err) => return refused(&err),
        };
        self.store.unread.notify_one();
        self.store.tell(owner);
        Ok(Reply::Appended { uid_validity, uid })
    }

    async fn contents(
        &self,
        owner: UserId,
        folder: Uuid,
        uid: u32,
        header_only: bool,
    ) -> Result<(Reply, Vec<u8>), Error> {
        let found = self
            .store
            .db
            .read(move |conn| {
                mailbox(conn, owner, folder)?;
                Ok::<_, Error>(
                    conn.prepare_cached(
                        "SELECT m.blob, m.size, m.received_at
                         FROM mail_placements p JOIN mail_messages m ON m.id = p.message_id
                         WHERE p.mailbox_id = ?1 AND p.uid = ?2",
                    )?
                    .query_row((folder, uid), |row| {
                        Ok((
                            crate::store::hash_from(row, 0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })
                    .optional()?,
                )
            })
            .await?;
        let Some((hash, size, received_at)) = found else {
            return Ok((Reply::Gone, Vec::new()));
        };
        let mut bytes = self.store.contents(hash).await?;
        if header_only {
            bytes.truncate(header_end(&bytes));
        }
        Ok((
            Reply::Contents {
                size: u64::try_from(size).unwrap_or_default(),
                received_at,
            },
            bytes,
        ))
    }

    /// The UIDs in `folder` of the messages Mail's index finds.
    async fn search(
        &self,
        owner: UserId,
        folder: Uuid,
        field: Field,
        text: &str,
    ) -> Result<Vec<u32>, Error> {
        let in_folder: Vec<(u32, MessageId)> = self
            .store
            .db
            .read(move |conn| {
                mailbox(conn, owner, folder)?;
                Ok::<_, Error>(
                    conn.prepare_cached(&format!(
                        "SELECT p.uid, p.message_id FROM mail_placements p
                         WHERE p.mailbox_id = ?1 AND {SHOWN} ORDER BY p.uid"
                    ))?
                    .query_map([folder], |row| {
                        Ok((row.get(0)?, MessageId::from_uuid(row.get(1)?)))
                    })?
                    .collect::<Result<_, _>>()?,
                )
            })
            .await?;
        let Some(words) = exact(text) else {
            // Nothing to look for matches everything.
            return Ok(in_folder.into_iter().map(|(uid, _)| uid).collect());
        };
        let query = match field {
            Field::From => format!("sender : ({words})"),
            Field::Recipients => format!("recipients : ({words})"),
            Field::Subject => format!("subject : ({words})"),
            Field::Body => format!("text : ({words})"),
            Field::Text => words,
        };
        let found: BTreeSet<MessageId> = self
            .store
            .index
            .read(move |conn| {
                conn.prepare_cached(
                    "SELECT message FROM messages
                     WHERE owner = ?1 AND id IN (SELECT rowid FROM words WHERE words MATCH ?2)",
                )?
                .query_map((owner.as_uuid(), query), |row| {
                    Ok(MessageId::from_uuid(row.get(0)?))
                })?
                .collect::<Result<_, _>>()
                .map_err(Error::from)
            })
            .await?;
        Ok(in_folder
            .into_iter()
            .filter(|(_, id)| found.contains(id))
            .map(|(uid, _)| uid)
            .collect())
    }
}

/// What the mail app hears when a question fails.
fn no_text(err: &Error) -> String {
    match err {
        Error::NoMailbox => "[NONEXISTENT] That folder doesn't exist any more.".into(),
        _ => "Accordion couldn't do that. Try again in a moment.".into(),
    }
}

fn no(text: &str) -> Reply {
    Reply::No { text: text.into() }
}

/// What the mail app hears when Mail refuses a change, with IMAP's code
/// for it. Anything else is a failure, which [`no_text`] says.
fn refused(err: &Error) -> Result<Reply, Error> {
    let code = match err {
        Error::LabelTaken => {
            return Ok(no(
                "[ALREADYEXISTS] There's already a folder with that name.",
            ));
        }
        Error::NoMailbox => "[NONEXISTENT]",
        Error::LabelName | Error::NotALabel | Error::AccountInbox => "[CANNOT]",
        Error::TooManyLabels => "[LIMIT]",
        Error::TooLarge => "[TOOBIG]",
        Error::Storage(storage::Error::QuotaFull) => {
            return Ok(no(
                "[OVERQUOTA] Your storage is full. Delete some mail or files, then try again.",
            ));
        }
        _ => return Err(Error::NotFound),
    };
    Ok(no(&format!("{code} {err}")))
}

fn check_uids(uids: &[u32]) -> Result<(), Error> {
    match uids.len() > MAX_UIDS {
        true => Err(Error::NotFound),
        false => Ok(()),
    }
}

/// A message that's waiting to be sent isn't shown, as on the web.
const SHOWN: &str = "NOT EXISTS (SELECT 1 FROM mail_drafts d
                     WHERE d.message_id = p.message_id AND d.send_at IS NOT NULL)";

/// The flags in the row's columns [`FLAG_COLUMNS`], starting at `first`.
fn flags_from(row: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<u8> {
    let mut flags = 0;
    for (offset, bit) in [SEEN, FLAGGED, ANSWERED, DRAFT, FORWARDED, DELETED]
        .into_iter()
        .enumerate()
    {
        if row.get::<_, bool>(first + offset)? {
            flags |= bit;
        }
    }
    Ok(flags)
}

/// A message's flags, and whether it's marked deleted in the folder.
const FLAG_COLUMNS: &str = "m.seen, m.starred, m.answered, m.draft, m.forwarded, p.deleted";

/// The folder's UID validity and next UID, if it's `owner`'s.
fn mailbox(conn: &Connection, owner: UserId, folder: Uuid) -> Result<(u32, u32), Error> {
    conn.prepare_cached(
        "SELECT uid_validity, uid_next FROM mail_mailboxes WHERE id = ?1 AND owner_id = ?2",
    )?
    .query_row((folder, owner.as_uuid()), |row| {
        Ok((row.get(0)?, row.get(1)?))
    })
    .optional()?
    .ok_or(Error::NoMailbox)
}

/// The account's modseq, which is at least that of anything in it.
fn modseq(conn: &Connection, owner: UserId) -> Result<u64, Error> {
    let modseq: i64 = conn
        .prepare_cached("SELECT modseq FROM mail_accounts WHERE owner_id = ?1")?
        .query_row([owner.as_uuid()], |row| row.get(0))
        .optional()?
        .unwrap_or_default();
    // IMAP has no modseq 0.
    Ok(u64::try_from(modseq).unwrap_or_default().max(1))
}

fn folders(conn: &Connection, owner: UserId) -> Result<Vec<Folder>, Error> {
    let mut folders: Vec<Folder> = conn
        .prepare_cached("SELECT id, role, name FROM mail_mailboxes WHERE owner_id = ?1")?
        .query_map([owner.as_uuid()], |row| {
            let role = role_from(row, 1)?;
            Ok(Folder {
                id: row.get(0)?,
                name: match role {
                    Some(Role::Inbox) => "INBOX".to_owned(),
                    _ => row.get(2)?,
                },
                role: role.map(|role| role.as_str().to_owned()),
            })
        })?
        .collect::<Result<_, _>>()?;
    // Mail's own first, in the sidebar's order, then labels by name.
    let order = |folder: &Folder| {
        let place = Role::ALL
            .iter()
            .position(|role| Some(role.as_str()) == folder.role.as_deref());
        (place.unwrap_or(Role::ALL.len()), folder.name.to_lowercase())
    };
    folders.sort_by_key(order);
    Ok(folders)
}

fn status(conn: &Connection, owner: UserId, folder: Uuid) -> Result<Reply, Error> {
    let (uid_validity, uid_next) = mailbox(conn, owner, folder)?;
    let (messages, unseen, deleted) = conn
        .prepare_cached(&format!(
            "SELECT count(*), coalesce(sum(m.seen = 0), 0), coalesce(sum(p.deleted), 0)
             FROM mail_placements p JOIN mail_messages m ON m.id = p.message_id
             WHERE p.mailbox_id = ?1 AND {SHOWN}"
        ))?
        .query_row([folder], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    Ok(Reply::Status {
        messages,
        unseen,
        deleted,
        uid_next,
        uid_validity,
        modseq: modseq(conn, owner)?,
    })
}

fn open(conn: &Connection, owner: UserId, folder: Uuid) -> Result<Opened, Error> {
    let (uid_validity, uid_next) = mailbox(conn, owner, folder)?;
    let messages = conn
        .prepare_cached(&format!(
            "SELECT p.uid, {FLAG_COLUMNS}, m.modseq
             FROM mail_placements p JOIN mail_messages m ON m.id = p.message_id
             WHERE p.mailbox_id = ?1 AND {SHOWN} ORDER BY p.uid"
        ))?
        .query_map([folder], entry_from)?
        .collect::<Result<_, _>>()?;
    Ok(Opened {
        uid_validity,
        uid_next,
        modseq: modseq(conn, owner)?,
        messages,
    })
}

fn entry_from(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    Ok((
        row.get(0)?,
        flags_from(row, 1)?,
        row.get::<_, i64>(7)?.max(1) as u64,
    ))
}

fn since(
    conn: &Connection,
    owner: UserId,
    folder: Uuid,
    after: u64,
    uid_next: u32,
) -> Result<Changes, Error> {
    let (_, next) = mailbox(conn, owner, folder)?;
    let after = i64::try_from(after).unwrap_or(i64::MAX);
    let changed = conn
        .prepare_cached(&format!(
            "SELECT p.uid, {FLAG_COLUMNS}, m.modseq
             FROM mail_placements p JOIN mail_messages m ON m.id = p.message_id
             WHERE p.mailbox_id = ?1 AND (m.modseq > ?2 OR p.uid >= ?3) AND {SHOWN}
             ORDER BY p.uid"
        ))?
        .query_map((folder, after, uid_next), entry_from)?
        .collect::<Result<_, _>>()?;
    let mut vanished: Vec<u32> = conn
        .prepare_cached("SELECT uid FROM mail_vanished WHERE mailbox_id = ?1 AND modseq > ?2")?
        .query_map((folder, after), |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    // Waiting to be sent counts as gone, until it's a draft again.
    vanished.extend(
        conn.prepare_cached(
            "SELECT p.uid FROM mail_placements p JOIN mail_drafts d ON d.message_id = p.message_id
             WHERE p.mailbox_id = ?1 AND d.send_at IS NOT NULL",
        )?
        .query_map([folder], |row| row.get::<_, u32>(0))?
        .collect::<Result<Vec<_>, _>>()?,
    );
    vanished.sort_unstable();
    vanished.dedup();
    Ok(Changes {
        uid_next: next,
        modseq: modseq(conn, owner)?,
        changed,
        vanished,
    })
}

fn facts(
    conn: &Connection,
    owner: UserId,
    folder: Uuid,
    uids: &[u32],
) -> Result<Vec<(u32, u64, String)>, Error> {
    mailbox(conn, owner, folder)?;
    let mut statement = conn.prepare_cached(
        "SELECT m.size, m.received_at
         FROM mail_placements p JOIN mail_messages m ON m.id = p.message_id
         WHERE p.mailbox_id = ?1 AND p.uid = ?2",
    )?;
    let mut facts = Vec::with_capacity(uids.len());
    for &uid in uids {
        let found = statement
            .query_row((folder, uid), |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .optional()?;
        if let Some((size, received_at)) = found {
            facts.push((uid, u64::try_from(size).unwrap_or_default(), received_at));
        }
    }
    Ok(facts)
}

/// Turns flags on and off for messages in one of `owner`'s folders. A mail
/// app can't change what's a draft, which Mail decides. Deleted is the
/// message's in this folder only.
fn flag(
    tx: &rusqlite::Transaction<'_>,
    owner: UserId,
    folder: Uuid,
    uids: &[u32],
    add: u8,
    remove: u8,
    unchanged_since: Option<u64>,
) -> Result<(Vec<Entry>, Vec<u32>), Error> {
    mailbox(tx, owner, folder)?;
    let settable = (ALL_FLAGS | DELETED) & !DRAFT;
    let (add, remove) = (add & settable, remove & settable);
    let mut modseq = None;
    let (mut changed, mut modified) = (Vec::new(), Vec::new());
    for &uid in uids {
        let found = tx
            .prepare_cached(&format!(
                "SELECT p.message_id, {FLAG_COLUMNS}, m.modseq
                 FROM mail_placements p JOIN mail_messages m ON m.id = p.message_id
                 WHERE p.mailbox_id = ?1 AND p.uid = ?2 AND {SHOWN}"
            ))?
            .query_row((folder, uid), |row| {
                Ok((
                    MessageId::from_uuid(row.get(0)?),
                    flags_from(row, 1)?,
                    row.get::<_, i64>(7)?,
                ))
            })
            .optional()?;
        let Some((id, flags, was)) = found else {
            continue;
        };
        if unchanged_since.is_some_and(|since| u64::try_from(was).unwrap_or_default() > since) {
            modified.push(uid);
            continue;
        }
        let then = (flags | add) & !remove;
        if then == flags {
            continue;
        }
        let modseq = match modseq {
            Some(modseq) => modseq,
            None => *modseq.insert(next_modseq(tx, owner)?),
        };
        touch(tx, owner, id, modseq)?;
        for (bit, flag) in [
            (SEEN, Flag::Seen),
            (FLAGGED, Flag::Starred),
            (ANSWERED, Flag::Answered),
            (FORWARDED, Flag::Forwarded),
        ] {
            if (then ^ flags) & bit != 0 {
                set_flag(tx, id, flag, then & bit != 0)?;
            }
        }
        if (then ^ flags) & DELETED != 0 {
            tx.prepare_cached(
                "UPDATE mail_placements SET deleted = ?3 WHERE mailbox_id = ?1 AND uid = ?2",
            )?
            .execute((folder, uid, then & DELETED != 0))?;
        }
        changed.push((uid, then, u64::try_from(modseq).unwrap_or_default()));
    }
    Ok((changed, modified))
}

/// What a folder is for, or `None` for a label. The caller has checked
/// it's the person's.
fn role_of(conn: &Connection, folder: Uuid) -> Result<Option<Role>, Error> {
    Ok(conn
        .prepare_cached("SELECT role FROM mail_mailboxes WHERE id = ?1")?
        .query_row([folder], |row| role_from(row, 0))?)
}

/// Whether a label has labels inside it.
fn has_nested(conn: &Connection, owner: UserId, folder: Uuid) -> Result<bool, Error> {
    mailbox(conn, owner, folder)?;
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM mail_mailboxes n, mail_mailboxes b
                            WHERE b.id = ?1 AND n.owner_id = b.owner_id
                            AND substr(n.name_key, 1, length(b.name_key) + 1) = b.name_key || '/')",
        )?
        .query_row([folder], |row| row.get(0))?)
}

/// The UID in Sent of a message Mail sent in the last day with this
/// Message-ID, if there is one.
fn sent_already(conn: &Connection, sent: Uuid, message_id: &str) -> Result<Option<u32>, Error> {
    let message_id = message_id
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>');
    Ok(conn
        .prepare_cached(
            "SELECT p.uid FROM mail_placements p JOIN mail_messages m ON m.id = p.message_id
             WHERE p.mailbox_id = ?1 AND p.received_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 day')
             AND json_extract(m.details, '$.message_id') = ?2 LIMIT 1")?
        .query_row((sent, message_id), |row| row.get(0))
        .optional()?)
}

/// What [`move_messages`] did.
struct Moved {
    reply: Reply,
    /// Messages moved into Spam, and out of it, for the spam filter.
    spam: Vec<MessageId>,
    good: Vec<MessageId>,
}

/// Copies or moves messages between two of `owner`'s folders, by Mail's
/// rules: copying adds a label, and into Trash or Spam takes a message out
/// of everything else, as on the web.
fn move_messages(
    tx: &rusqlite::Transaction<'_>,
    owner: UserId,
    from: Uuid,
    uids: &[u32],
    to: Uuid,
    copy: bool,
) -> Result<Moved, Error> {
    mailbox(tx, owner, from)?;
    let (uid_validity, _) = mailbox(tx, owner, to)?;
    let refuse = |text: &str| {
        Ok(Moved {
            reply: no(text),
            spam: Vec::new(),
            good: Vec::new(),
        })
    };
    let (from_role, to_role) = (role_of(tx, from)?, role_of(tx, to)?);
    match to_role {
        Some(Role::Snoozed) => {
            return refuse("[CANNOT] Snooze messages in Accordion Mail on the web.");
        }
        Some(Role::Drafts) => return refuse("[CANNOT] Only drafts go in Drafts."),
        _ => {}
    }
    if from == to {
        return refuse("[CANNOT] They're in that folder already.");
    }
    let mut moved = Moved {
        reply: Reply::Done,
        spam: Vec::new(),
        good: Vec::new(),
    };
    let (mut copied, mut gone) = (Vec::new(), Vec::new());
    let add = BTreeSet::from([MailboxId::from_uuid(to)]);
    let remove = match copy {
        true => BTreeSet::new(),
        false => BTreeSet::from([MailboxId::from_uuid(from)]),
    };
    let mut modseq = None;
    for &uid in uids {
        let Some(id) = in_folder(tx, from, uid)? else {
            continue;
        };
        let modseq = match modseq {
            Some(modseq) => modseq,
            None => *modseq.insert(next_modseq(tx, owner)?),
        };
        touch(tx, owner, id, modseq)?;
        arrange(tx, owner, id, &add, &remove)?;
        if let Some(new) = uid_in(tx, to, id)? {
            copied.push((uid, new));
        }
        if uid_in(tx, from, id)?.is_none() {
            gone.push(uid);
        }
        match (from_role, to_role) {
            (_, Some(Role::Spam)) => moved.spam.push(id),
            (Some(Role::Spam), _) => moved.good.push(id),
            _ => {}
        }
    }
    moved.reply = Reply::Moved {
        uid_validity,
        copied,
        gone,
    };
    Ok(moved)
}

/// The message shown in a folder at `uid`.
fn in_folder(conn: &Connection, folder: Uuid, uid: u32) -> Result<Option<MessageId>, Error> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT p.message_id FROM mail_placements p
             WHERE p.mailbox_id = ?1 AND p.uid = ?2 AND {SHOWN}"
        ))?
        .query_row((folder, uid), |row| Ok(MessageId::from_uuid(row.get(0)?)))
        .optional()?)
}

/// A message's UID in a folder, if it's there.
fn uid_in(conn: &Connection, folder: Uuid, id: MessageId) -> Result<Option<u32>, Error> {
    Ok(conn
        .prepare_cached(
            "SELECT uid FROM mail_placements WHERE mailbox_id = ?1 AND message_id = ?2",
        )?
        .query_row((folder, id.as_uuid()), |row| row.get(0))
        .optional()?)
}

/// Takes the messages marked deleted out of one of `owner`'s folders, or
/// only those of `uids`, and returns their UIDs. In Trash or Spam that
/// deletes them for good, and a draft in nothing but Drafts goes too, as
/// it does on the web. Elsewhere a message leaves that folder only: one
/// left in no folder goes to Archive, and one in nothing but Archive goes
/// to Trash.
fn expunge(
    tx: &rusqlite::Transaction<'_>,
    owner: UserId,
    folder: Uuid,
    uids: Option<&[u32]>,
) -> Result<Vec<u32>, Error> {
    mailbox(tx, owner, folder)?;
    let role = role_of(tx, folder)?;
    let marked: Vec<(u32, MessageId)> = tx
        .prepare_cached(&format!(
            "SELECT p.uid, p.message_id FROM mail_placements p
             WHERE p.mailbox_id = ?1 AND p.deleted = 1 AND {SHOWN} ORDER BY p.uid"
        ))?
        .query_map([folder], |row| {
            Ok((row.get(0)?, MessageId::from_uuid(row.get(1)?)))
        })?
        .collect::<Result<_, _>>()?;
    let marked: Vec<(u32, MessageId)> = match uids {
        Some(uids) => {
            let wanted: BTreeSet<u32> = uids.iter().copied().collect();
            marked
                .into_iter()
                .filter(|(uid, _)| wanted.contains(uid))
                .collect()
        }
        None => marked,
    };
    if marked.is_empty() {
        return Ok(Vec::new());
    }
    let here = BTreeSet::from([MailboxId::from_uuid(folder)]);
    let trash = BTreeSet::from([crate::store::role_id(tx, owner, Role::Trash)?]);
    let none = BTreeSet::new();
    let modseq = next_modseq(tx, owner)?;
    let mut gone = Vec::with_capacity(marked.len());
    for (uid, id) in marked {
        touch(tx, owner, id, modseq)?;
        let elsewhere: bool = tx
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM mail_placements
                                WHERE message_id = ?1 AND mailbox_id != ?2)",
            )?
            .query_row((id.as_uuid(), folder), |row| row.get(0))?;
        match role {
            Some(Role::Trash | Role::Spam) => erase(tx, id)?,
            Some(Role::Drafts) if !elsewhere => erase(tx, id)?,
            Some(Role::Archive) if !elsewhere => arrange(tx, owner, id, &trash, &none)?,
            _ => arrange(tx, owner, id, &none, &here)?,
        }
        gone.push(uid);
    }
    Ok(gone)
}

/// Where a message's header ends, with the blank line after it. A
/// message with no blank line is all header.
fn header_end(bytes: &[u8]) -> usize {
    let mut at = 0;
    while at < bytes.len() {
        let end = bytes[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |end| at + end + 1);
        let line = &bytes[at..end];
        if line == b"\r\n" || line == b"\n" {
            return end;
        }
        at = end;
    }
    bytes.len()
}

/// Stops a task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use accordion_core::db::Database;

    use super::*;

    /// Every question about a folder checks whose it is, so `mail-imap`,
    /// even taken over, can't reach anyone else's mail.
    #[tokio::test]
    async fn nobody_reaches_anyone_elses_folders() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("accordion.db")).unwrap();
        db.migrate(crate::OWNER, crate::MIGRATIONS).await.unwrap();
        let (sam, kim) = (UserId::generate(), UserId::generate());
        let sams_inbox: Uuid = db
            .write(move |tx| {
                ensure_account(tx, sam)?;
                ensure_account(tx, kim)?;
                tx.query_row(
                    "SELECT id FROM mail_mailboxes WHERE owner_id = ?1 AND role = 'inbox'",
                    [sam.as_uuid()],
                    |row| row.get(0),
                )
                .map_err(Error::from)
            })
            .await
            .unwrap();
        db.read(move |conn| {
            assert!(open(conn, sam, sams_inbox).is_ok());
            assert!(matches!(open(conn, kim, sams_inbox), Err(Error::NoMailbox)));
            assert!(matches!(
                status(conn, kim, sams_inbox),
                Err(Error::NoMailbox)
            ));
            assert!(matches!(
                since(conn, kim, sams_inbox, 0, 1),
                Err(Error::NoMailbox)
            ));
            assert!(matches!(
                facts(conn, kim, sams_inbox, &[1]),
                Err(Error::NoMailbox)
            ));
            assert!(matches!(
                mailbox(conn, kim, sams_inbox),
                Err(Error::NoMailbox)
            ));
            assert!(
                folders(conn, kim)
                    .unwrap()
                    .iter()
                    .all(|folder| folder.id != sams_inbox)
            );
            Ok::<_, Error>(())
        })
        .await
        .unwrap();
        let flagged = db
            .write(move |tx| flag(tx, kim, sams_inbox, &[1], SEEN, 0, None))
            .await;
        assert!(matches!(flagged, Err(Error::NoMailbox)));
        // Nor change them: moving from or to them, or taking from them.
        let kims_inbox: Uuid = db
            .read(move |conn| {
                conn.query_row(
                    "SELECT id FROM mail_mailboxes WHERE owner_id = ?1 AND role = 'inbox'",
                    [kim.as_uuid()],
                    |row| row.get(0),
                )
                .map_err(Error::from)
            })
            .await
            .unwrap();
        for (from, to) in [(sams_inbox, kims_inbox), (kims_inbox, sams_inbox)] {
            let moved = db
                .write(move |tx| move_messages(tx, kim, from, &[1], to, false))
                .await;
            assert!(matches!(moved, Err(Error::NoMailbox)));
        }
        let expunged = db.write(move |tx| expunge(tx, kim, sams_inbox, None)).await;
        assert!(matches!(expunged, Err(Error::NoMailbox)));
        let nested = db.read(move |conn| has_nested(conn, kim, sams_inbox)).await;
        assert!(matches!(nested, Err(Error::NoMailbox)));
    }

    #[test]
    fn finds_where_the_header_ends() {
        assert_eq!(header_end(b"Subject: Hi\r\n\r\nHello.\r\n"), 15);
        assert_eq!(header_end(b"Subject: Hi\n\nHello.\n"), 13);
        assert_eq!(header_end(b"Subject: Hi\r\n"), 13);
        assert_eq!(header_end(b"\r\nHello."), 2);
    }
}
