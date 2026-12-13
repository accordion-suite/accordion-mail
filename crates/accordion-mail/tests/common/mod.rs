//! The test server: core's services with Mail running on them, and two
//! people.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use accordion_core::coedit::{CoEditing, Timing};
use accordion_core::db::Database;
use accordion_core::events::Events;
use accordion_core::identity::{Identity, NewUser};
use accordion_core::live::Live;
use accordion_core::packs::Packs;
use accordion_core::storage::Storage;
use accordion_core::takeout::{self, Imports, Takeout};
use accordion_core::texts::{self, Texts};
use accordion_core::thumbnails::{Thumbnails, Tools};
use accordion_core::transcripts::Transcripts;
use accordion_mail::{Mail, Message, New, Reading, Store};
use accordion_module::{Module, Services, Stopping};
use accordion_types::{MessageId, Role, UserId};
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub struct Server {
    pub dir: tempfile::TempDir,
    running: Option<(watch::Sender<bool>, JoinHandle<()>)>,
    /// Whether Mail can read messages, or its sandbox is missing.
    pub services: Services,
    pub store: Store,
    pub alex: UserId,
    pub sam: UserId,
}

pub async fn start() -> Server {
    start_with(env!("CARGO_BIN_EXE_accordion-mail-sandbox")).await
}

pub async fn start_with(sandbox: &str) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(&dir.path().join("accordion.db")).unwrap();
    let identity = Identity::new(db.clone()).await.unwrap();
    let storage = Storage::open(db.clone(), identity.clone(), &dir.path().join("storage"))
        .await
        .unwrap();
    // Messages are read in the sandbox.
    let thumbnails = Thumbnails::open(
        db.clone(),
        storage.clone(),
        dir.path(),
        Tools::installed(sandbox),
    )
    .await
    .unwrap();
    let texts = Texts::open(
        db.clone(),
        storage.clone(),
        thumbnails.clone(),
        dir.path(),
        texts::Tools::installed("/nonexistent"),
    )
    .await
    .unwrap();
    let events = Events::open(db.clone()).await.unwrap();
    let takeout = Imports::open(
        db.clone(),
        storage.clone(),
        events.clone(),
        Takeout::new(takeout::Tools::installed("/nonexistent"), dir.path()),
    )
    .await
    .unwrap();
    let services = Services {
        db: db.clone(),
        coediting: CoEditing::open(
            db.clone(),
            storage.clone(),
            identity.clone(),
            Timing::default(),
        )
        .await
        .unwrap(),
        identity: identity.clone(),
        storage: storage.clone(),
        events,
        thumbnails,
        texts,
        transcripts: Transcripts::canned(db.clone(), storage, dir.path(), |_| None)
            .await
            .unwrap(),
        live: Live::new(db.clone(), &identity),
        link_origin: watch::channel(None).1,
        takeout,
        packs: Packs::canned(db, dir.path()).await.unwrap(),
    };
    let mut server = Server {
        store: Store::open(&services).await.unwrap(),
        alex: person(&identity, "alex", Role::Owner).await,
        sam: person(&identity, "sam", Role::User).await,
        services,
        dir,
        running: None,
    };
    server.start_mail().await;
    server
}

async fn person(identity: &Identity, username: &str, role: Role) -> UserId {
    identity
        .create_user(NewUser {
            username: username.into(),
            display_name: username.into(),
            role,
            password: "correct horse".into(),
        })
        .await
        .unwrap()
        .id
}

impl Server {
    /// Starts Mail, as the server does when it starts or an admin turns
    /// Mail on.
    pub async fn start_mail(&mut self) {
        let (stop, stopping) = watch::channel(false);
        let started = Mail
            .start(self.services.clone(), Stopping::new(stopping))
            .await
            .unwrap();
        self.running = Some((stop, tokio::spawn(started.background.unwrap())));
    }

    pub async fn stop_mail(&mut self) {
        let (stop, running) = self.running.take().unwrap();
        stop.send_replace(true);
        running.await.unwrap();
    }

    /// Stops Mail and starts it again. Tests change mail through a store
    /// of their own, which the running module's doesn't hear, so this also
    /// carries out what they did.
    pub async fn restart(&mut self) {
        if self.running.is_some() {
            self.stop_mail().await;
        }
        self.start_mail().await;
    }

    pub async fn deliver(&self, owner: UserId, message: &str) -> MessageId {
        self.store
            .deliver(owner, message.as_bytes(), New::default())
            .await
            .unwrap()
    }

    /// Where `owner`'s Maildir is, by their username.
    pub fn maildir(&self, username: &str) -> PathBuf {
        self.dir.path().join("storage/mail").join(username)
    }

    /// Waits until Mail has nothing left to read or to show on disk.
    pub async fn settle(&self) {
        for _ in 0..600 {
            let busy: bool = self
                .services
                .db
                .read(|conn| {
                    conn.query_row(
                        "SELECT EXISTS (SELECT 1 FROM mail_messages WHERE reader IS NULL)
                             OR EXISTS (SELECT 1 FROM mail_maildir_waiting)
                             OR (SELECT count(*) FROM mail_mailboxes)
                                <> (SELECT count(*) FROM mail_maildir_mailboxes)
                             OR EXISTS (SELECT 1 FROM mail_mailboxes b
                                        JOIN mail_maildir_mailboxes s ON s.mailbox_id = b.id
                                        WHERE s.folder <> b.folder)",
                        [],
                        |row| row.get(0),
                    )
                })
                .await
                .map_err(|err: accordion_core::db::rusqlite::Error| err)
                .unwrap();
            if !busy {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("Mail never finished its work");
    }

    pub async fn read(
        &self,
        owner: UserId,
        id: MessageId,
    ) -> (Message, accordion_mail::message::Read) {
        let message = self.store.message(owner, id).await.unwrap();
        match message.reading.clone() {
            Reading::Done(read) => (message, *read),
            other => panic!("not read: {other:?}"),
        }
    }
}

/// Every file under `dir`, as paths inside it, sorted.
pub fn files(dir: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, root, found);
            } else if path.file_name().unwrap() != "maildirfolder" {
                found.push(path.strip_prefix(root).unwrap().display().to_string());
            }
        }
    }
    let mut found = Vec::new();
    walk(dir, dir, &mut found);
    found.sort();
    found
}
