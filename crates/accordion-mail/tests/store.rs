//! Keeps, reads, and arranges messages, and checks the Maildir on disk.

mod common;

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, UNIX_EPOCH};

use accordion_core::storage::{self, LeaveFiles};
use accordion_mail::{Error, Flag, New, READ_TRIES, Reading, Role};
use common::{files, start, start_with};

fn message(id: &str, subject: &str, replies_to: &str) -> String {
    let replies_to = match replies_to {
        "" => String::new(),
        id => format!("In-Reply-To: <{id}>\r\n"),
    };
    format!(
        "From: Kim <kim@example.com>\r\nTo: alex@example.org\r\nSubject: {subject}\r\n\
         Message-ID: <{id}>\r\n{replies_to}\r\nHello from {id}.\r\n"
    )
}

/// Waits for `done`, for up to 20 seconds.
async fn until(what: &str, done: impl AsyncFn() -> bool) {
    for _ in 0..1000 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("gave up waiting until {what}");
}

/// The flags at the end of each file's name, by folder.
fn shown(dir: &std::path::Path) -> Vec<(String, String)> {
    files(dir)
        .into_iter()
        .map(|file| {
            let (path, flags) = file.split_once(":2,").unwrap_or_else(|| panic!("{file}"));
            let folder = path.split("cur/").next().unwrap().trim_end_matches('/');
            (folder.to_owned(), flags.to_owned())
        })
        .collect()
}

fn folder(name: &str, flags: &str) -> (String, String) {
    (name.to_owned(), flags.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_kept_read_and_shown_in_the_maildir() {
    let mut server = start().await;
    let text = message("1@example.com", "Dinner", "");
    let sent = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let id = server
        .store
        .deliver(
            server.alex,
            text.as_bytes(),
            New {
                received: Some(sent),
                ..New::default()
            },
        )
        .await
        .unwrap();
    server.restart().await;
    server.settle().await;

    let (kept, read) = server.read(server.alex, id).await;
    assert_eq!(read.subject, "Dinner");
    assert_eq!(read.from[0].address, "kim@example.com");
    assert_eq!(read.preview, "Hello from 1@example.com.");
    assert_eq!(kept.received_at, "2023-11-14T22:13:20.000Z");
    assert_eq!(
        server.store.contents(kept.hash).await.unwrap(),
        text.as_bytes()
    );

    let maildir = server.maildir("alex");
    assert_eq!(shown(&maildir), [folder("", "")]);
    let file = maildir.join(&files(&maildir)[0]);
    assert_eq!(std::fs::read(&file).unwrap(), text.as_bytes());
    let name = file.file_name().unwrap().to_str().unwrap().to_owned();
    assert!(name.starts_with("1700000000."), "{name}");
    assert!(name.contains(&format!(",S={}:2,", text.len())), "{name}");
    for part in ["cur", "new", "tmp", ".Sent/cur", ".Trash/tmp"] {
        assert!(maildir.join(part).is_dir(), "{part}");
    }
    assert!(maildir.join(".Drafts/maildirfolder").is_file());

    // It's a link to the one copy, and counts toward the owner's limit.
    let stored = server.services.storage.contents_file(kept.hash);
    assert_eq!(
        std::fs::metadata(&file).unwrap().ino(),
        std::fs::metadata(stored).unwrap().ino()
    );
    let usage = server.services.storage.usage(server.alex).await.unwrap();
    assert_eq!(usage.used, text.len() as u64);

    // Nobody else's mail has it.
    let other = server.store.message(server.sam, id).await;
    assert!(matches!(other, Err(Error::NotFound)), "{other:?}");
    server.store.mailboxes(server.sam).await.unwrap();
    let other = server
        .store
        .flag(server.sam, &[id], &[Flag::Seen], &[])
        .await;
    assert!(matches!(other, Err(Error::NotFound)), "{other:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_join_threads_in_any_order() {
    let mut server = start().await;
    let alex = server.alex;
    // The first two replies arrive before what joins them.
    let third = server
        .deliver(alex, &message("3@x", "Re: Trip", "2@x"))
        .await;
    let first = server.deliver(alex, &message("1@x", "Trip", "")).await;
    let other = server
        .deliver(alex, &message("9@x", "Something else", "1@x"))
        .await;
    server.restart().await;
    server.settle().await;
    let thread = async |id| server.store.message(alex, id).await.unwrap().thread;
    assert_ne!(thread(third).await, thread(first).await);

    let second = server
        .deliver(alex, &message("2@x", "RE: trip", "1@x"))
        .await;
    server.restart().await;
    server.settle().await;
    let thread = async |id| server.store.message(alex, id).await.unwrap().thread;
    let joined = thread(first).await;
    assert_eq!(thread(second).await, joined);
    assert_eq!(thread(third).await, joined);
    // A new subject starts a new thread, even as a reply.
    assert_ne!(thread(other).await, joined);
    let messages = server.store.thread(alex, joined).await.unwrap();
    assert_eq!(messages.len(), 3);

    // The same IDs in someone else's mail are a thread of their own.
    let sams = server
        .deliver(server.sam, &message("1@x", "Trip", ""))
        .await;
    server.restart().await;
    server.settle().await;
    let sams = server.store.message(server.sam, sams).await.unwrap();
    assert_ne!(sams.thread, joined);
}

#[tokio::test(flavor = "multi_thread")]
async fn labels_and_flags_follow_to_the_maildir() {
    let mut server = start().await;
    let alex = server.alex;
    let store = server.store.clone();
    let id = server.deliver(alex, &message("1@x", "Bill", "")).await;
    let invoices = store.make_label(alex, " Work / Invoices ").await.unwrap();
    let home = store.make_label(alex, "Home").await.unwrap();
    store
        .arrange(alex, &[id], &[invoices, home], &[])
        .await
        .unwrap();
    store
        .flag(alex, &[id], &[Flag::Seen, Flag::Starred], &[])
        .await
        .unwrap();
    server.restart().await;
    server.settle().await;
    let maildir = server.maildir("alex");
    assert_eq!(
        shown(&maildir),
        [
            folder(".Home", "FS"),
            folder(".Work.Invoices", "FS"),
            folder("", "FS"),
        ]
    );
    let names: Vec<String> = store
        .mailboxes(alex)
        .await
        .unwrap()
        .into_iter()
        .map(|mailbox| mailbox.name)
        .collect();
    assert_eq!(
        names,
        [
            "Inbox",
            "Snoozed",
            "Drafts",
            "Sent",
            "Archive",
            "Spam",
            "Trash",
            "Home",
            "Work",
            "Work/Invoices"
        ]
    );

    // Two labels swap names, and one takes its nested label along.
    let work = store
        .mailboxes(alex)
        .await
        .unwrap()
        .into_iter()
        .find(|mailbox| mailbox.name == "Work")
        .unwrap()
        .id;
    let taken = store.rename_label(alex, work, "home").await;
    assert!(matches!(taken, Err(Error::LabelTaken)), "{taken:?}");
    store.rename_label(alex, home, "Swap").await.unwrap();
    store.rename_label(alex, work, "Home").await.unwrap();
    store.rename_label(alex, home, "Work").await.unwrap();
    store
        .flag(alex, &[id], &[Flag::Answered], &[Flag::Starred])
        .await
        .unwrap();
    server.restart().await;
    server.settle().await;
    assert_eq!(
        shown(&maildir),
        [
            folder(".Home.Invoices", "RS"),
            folder(".Work", "RS"),
            folder("", "RS"),
        ]
    );
    assert!(!maildir.join(".Work.Invoices").exists());

    // Archive takes it out of Inbox and nothing else.
    let archive = store.mailbox(alex, Role::Archive).await.unwrap();
    store.arrange(alex, &[id], &[archive], &[]).await.unwrap();
    // Deleting both its labels leaves it in Archive.
    store.delete_label(alex, work).await.unwrap();
    store.delete_label(alex, home).await.unwrap();
    server.restart().await;
    server.settle().await;
    assert_eq!(shown(&maildir), [folder(".Archive", "RS")]);
    assert!(!maildir.join(".Home.Invoices").exists());

    for (id, expected) in [(archive, "a role"), (work, "gone")] {
        let refused = store.delete_label(alex, id).await;
        assert!(
            matches!(refused, Err(Error::NotALabel | Error::NoMailbox)),
            "{expected}: {refused:?}"
        );
    }
    for name in ["", "/", "a//b", "a/", "inbox", "a\nb", &"x".repeat(300)] {
        let refused = store.make_label(alex, name).await;
        assert!(
            matches!(refused, Err(Error::LabelName | Error::LabelTaken)),
            "{name:?}: {refused:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn trash_gives_back_what_it_took_until_its_deleted() {
    let mut server = start().await;
    let alex = server.alex;
    let store = server.store.clone();
    let id = server.deliver(alex, &message("1@x", "Keep", "")).await;
    let label = store.make_label(alex, "Family").await.unwrap();
    let place = async |role| store.mailbox(alex, role).await.unwrap();
    let (inbox, archive) = (place(Role::Inbox).await, place(Role::Archive).await);
    let (spam, trash) = (place(Role::Spam).await, place(Role::Trash).await);
    let places = async || store.message(alex, id).await.unwrap().mailboxes;

    store.arrange(alex, &[id], &[label], &[]).await.unwrap();
    let refused = store.delete(alex, &[id]).await;
    assert!(matches!(refused, Err(Error::NotInTrash)), "{refused:?}");

    store.arrange(alex, &[id], &[trash], &[]).await.unwrap();
    assert_eq!(places().await, BTreeSet::from([trash]));
    // From Trash to Spam, it still remembers where it was.
    store.arrange(alex, &[id], &[spam], &[]).await.unwrap();
    assert_eq!(places().await, BTreeSet::from([spam]));
    store.arrange(alex, &[id], &[], &[spam]).await.unwrap();
    assert_eq!(places().await, BTreeSet::from([inbox, label]));

    // Out of everything is Archive, never nowhere.
    store
        .arrange(alex, &[id], &[], &[inbox, label])
        .await
        .unwrap();
    assert_eq!(places().await, BTreeSet::from([archive]));

    // Someone else's mailbox is refused, and nothing changes.
    let sams = store.mailbox(server.sam, Role::Inbox).await.unwrap();
    let refused = store.arrange(alex, &[id], &[sams], &[archive]).await;
    assert!(matches!(refused, Err(Error::NoMailbox)), "{refused:?}");
    assert_eq!(places().await, BTreeSet::from([archive]));

    store.arrange(alex, &[id], &[trash], &[]).await.unwrap();
    server.restart().await;
    server.settle().await;
    assert_eq!(shown(&server.maildir("alex")), [folder(".Trash", "")]);
    // Not old enough to go by itself.
    store.clear_old(30).await.unwrap();
    store.delete(alex, &[id]).await.unwrap();
    server.restart().await;
    server.settle().await;
    assert_eq!(shown(&server.maildir("alex")), []);
    assert_eq!(server.services.storage.usage(alex).await.unwrap().used, 0);
    let gone = store.message(alex, id).await;
    assert!(matches!(gone, Err(Error::NotFound)), "{gone:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_maildir_catches_up_after_stops_restores_and_renames() {
    let mut server = start().await;
    let (alex, sam) = (server.alex, server.sam);
    for n in 0..3 {
        server
            .deliver(alex, &message(&format!("{n}@x"), "Hi", ""))
            .await;
    }
    server.deliver(sam, &message("s@x", "Hi", "")).await;
    server.restart().await;
    server.settle().await;
    let alexs = files(&server.maildir("alex"));
    let sams = files(&server.maildir("sam"));
    assert_eq!((alexs.len(), sams.len()), (3, 1));

    // A restored backup has the database and contents, and no Maildir.
    server.stop_mail().await;
    std::fs::remove_dir_all(server.dir.path().join("storage/mail")).unwrap();
    server.start_mail().await;
    let trash = server.maildir("sam").join(".Trash/tmp");
    until("the Maildir is made again", async || trash.is_dir()).await;
    server.settle().await;
    assert_eq!(files(&server.maildir("alex")), alexs);
    assert_eq!(files(&server.maildir("sam")), sams);

    // Stopping partway: recorded, but never made, and half made.
    server.stop_mail().await;
    let id = server.deliver(alex, &message("late@x", "Hi", "")).await;
    let text = id.as_uuid().as_bytes().to_vec();
    server
        .services
        .db
        .write(move |tx| {
            tx.execute(
                "INSERT INTO mail_maildir_files (message_id, mailbox_id, name)
                 SELECT ?1, mailbox_id, 'stale' FROM mail_placements WHERE message_id = ?1",
                [text],
            )
        })
        .await
        .unwrap();
    std::fs::write(server.maildir("alex").join("cur/stale"), "old").unwrap();
    server.start_mail().await;
    server.settle().await;
    let now = files(&server.maildir("alex"));
    assert_eq!(now.len(), 4, "{now:?}");
    assert!(now.iter().all(|file| !file.contains("stale")), "{now:?}");

    // Two people swap usernames.
    for (who, username) in [(alex, "someone"), (sam, "alex"), (alex, "sam")] {
        rename(&server, who, username).await;
    }
    server.restart().await;
    let moved = server.maildir("sam");
    until("the folders swap", async || {
        moved.is_dir() && files(&moved).len() == 4
    })
    .await;
    server.settle().await;
    assert_eq!(files(&server.maildir("sam")), now);
    assert_eq!(files(&server.maildir("alex")), sams);

    // A deleted account's mail goes, and the other's stays.
    server
        .services
        .storage
        .remove_owner(sam, LeaveFiles::Delete)
        .await
        .unwrap();
    server.services.identity.delete_member(sam).await.unwrap();
    server.restart().await;
    let left = server.maildir("alex");
    until("the mail is gone", async || !left.exists()).await;
    server.settle().await;
    assert_eq!(files(&server.maildir("sam")), now);
    let left: i64 = server
        .services
        .db
        .read(|conn| conn.query_row("SELECT count(*) FROM mail_messages", [], |row| row.get(0)))
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap();
    assert_eq!(left, 4);
}

async fn rename(server: &common::Server, who: accordion_types::UserId, username: &str) {
    server
        .services
        .identity
        .rename_member(who, username, username)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_cant_be_read_is_still_kept() {
    // Nothing answers as the sandbox.
    let mut server = start_with("/nonexistent").await;
    // Stopped first, or on a busy computer its first look could find the
    // message and count as a try.
    server.stop_mail().await;
    let alex = server.alex;
    let text = message("1@x", "Safe", "");
    let id = server.deliver(alex, &text).await;
    let reading =
        async |server: &common::Server| server.store.message(alex, id).await.unwrap().reading;
    assert_eq!(reading(&server).await, Reading::Waiting);
    // Each start tries it once, until it's given up on.
    for tries in 1..=i64::from(READ_TRIES) {
        server.restart().await;
        until("it's tried", async || tries_of(&server).await >= tries).await;
        let given_up = tries == i64::from(READ_TRIES);
        assert_eq!(reading(&server).await == Reading::Failed, given_up);
    }
    server.settle().await;
    let kept = server.store.message(alex, id).await.unwrap();
    let contents = server.store.contents(kept.hash).await.unwrap();
    assert_eq!(contents, text.as_bytes());
    assert_eq!(shown(&server.maildir("alex")), [folder("", "")]);
}

async fn tries_of(server: &common::Server) -> i64 {
    server
        .services
        .db
        .read(|conn| conn.query_row("SELECT tries FROM mail_messages", [], |row| row.get(0)))
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_account_and_a_huge_message_are_turned_away() {
    let server = start().await;
    let storage = &server.services.storage;
    storage.set_quota(server.alex, Some(50)).await.unwrap();
    let full = server
        .store
        .deliver(
            server.alex,
            message("1@x", "Too much", "").as_bytes(),
            New::default(),
        )
        .await;
    assert!(
        matches!(full, Err(Error::Storage(storage::Error::QuotaFull))),
        "{full:?}"
    );
    let huge = server
        .store
        .deliver(server.sam, tokio::io::repeat(b'x'), New::default())
        .await;
    assert!(matches!(huge, Err(Error::TooLarge)), "{huge:?}");
    assert_eq!(storage.usage(server.sam).await.unwrap().used, 0);
}

/// Not a test: how quickly mail is taken in, read, and shown. Run it with
/// `cargo test --release --test store -- --ignored --nocapture speed`.
#[ignore = "measures speed"]
#[tokio::test(flavor = "multi_thread")]
async fn speed() {
    const MESSAGES: u32 = 1000;
    let mut server = start().await;
    server.stop_mail().await;
    let body = "Some words for the body of a message.\r\n".repeat(500);
    let started = std::time::Instant::now();
    for n in 0..MESSAGES {
        let text = message(&format!("{n}@x"), "Hi", "") + &body;
        server.deliver(server.alex, &text).await;
    }
    println!("kept: {:?} each", started.elapsed() / MESSAGES);
    let started = std::time::Instant::now();
    server.start_mail().await;
    until("the Maildir is done", async || {
        let cur = server.maildir("alex").join("cur");
        std::fs::read_dir(cur).is_ok_and(|files| files.count() == MESSAGES as usize)
    })
    .await;
    println!("shown: {:?} each", started.elapsed() / MESSAGES);
    server.settle().await;
    println!("read: {:?} each", started.elapsed() / MESSAGES);
}
