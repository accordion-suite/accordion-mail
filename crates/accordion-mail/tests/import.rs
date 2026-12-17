//! Bringing Gmail's mail from Google Takeout (decision 44, step 4): a
//! made-up export with Gmail's `.mbox` file, read in the sandbox and kept
//! with its labels, conversations, and categories.

mod common;

use std::collections::BTreeSet;
use std::io::Write;
use std::time::Duration;

use accordion_core::db::rusqlite;
use accordion_core::takeout::Take;
use accordion_core::takeout::imports::{Import, State};
use accordion_types::{ItemId, UserId};
use tokio::io::AsyncReadExt;
use tokio::sync::oneshot;
use zip::write::SimpleFileOptions;

/// One message as Gmail writes it in its `.mbox` file.
fn message(id: &str, date: &str, labels: &str, thread: &str, headers: &str, body: &str) -> String {
    let from_line = match id {
        "" => format!("From kim@example.com {date}"),
        id => format!("From {id}@xxx {date}"),
    };
    format!(
        "{from_line}\r\nX-GM-THRID: {thread}\r\nX-Gmail-Labels: {labels}\r\n{headers}\r\n{body}\r\n\r\n"
    )
}

fn mbox(extra: bool) -> String {
    let mut mbox = String::new();
    mbox += &message(
        "1001",
        "Mon Jan 05 09:00:00 +0000 2026",
        "Inbox,Unread,Category Promotions,Trips/2026",
        "5001",
        "From: Shop <deals@shop.example>\r\nTo: sam@gmail.com\r\nSubject: Winter sale\r\n\
         Message-ID: <one@shop.example>\r\n",
        "Everything is half off.",
    );
    mbox += &message(
        "1002",
        "Mon Jan 05 10:00:00 +0000 2026",
        "Sent,Opened",
        "5001",
        "From: Sam <sam@gmail.com>\r\nTo: deals@shop.example\r\nSubject: Re: Winter sale\r\n\
         Message-ID: <two@gmail.com>\r\nIn-Reply-To: <one@shop.example>\r\n",
        "Do you ship abroad?\r\n>From the look of it, yes.",
    );
    mbox += &message(
        "1003",
        "Tue Jan 06 08:00:00 +0000 2026",
        "Archived,Starred,Important,Work,Archive",
        "5003",
        "From: Lee <lee@work.example>\r\nTo: sam@gmail.com\r\nSubject: Budget\r\n",
        "The numbers are in.",
    );
    mbox += &message(
        "1004",
        "Tue Jan 06 09:00:00 +0000 2026",
        "Spam,Category Updates",
        "5004",
        "From: Prize <win@prize.example>\r\nTo: sam@gmail.com\r\nSubject: You won\r\n",
        "Claim it now.",
    );
    mbox += &message(
        "1005",
        "Wed Jan 07 09:00:00 +0000 2026",
        "Trash,Work",
        "5005",
        "From: Lee <lee@work.example>\r\nTo: sam@gmail.com\r\nSubject: Old plan\r\n",
        "Never mind.",
    );
    mbox += &message(
        "",
        "Thu Jan 08 09:00:00 +0000 2026",
        "Inbox,Category Social",
        "5006",
        "From: Kim <kim@example.com>\r\nTo: sam@gmail.com\r\nSubject: Photos\r\n",
        "From the trip.",
    );
    if extra {
        mbox += &message(
            "1007",
            "Fri Jan 09 09:00:00 +0000 2026",
            "Inbox",
            "5001",
            "From: Shop <deals@shop.example>\r\nTo: sam@gmail.com\r\nSubject: Re: Winter sale\r\n\
             In-Reply-To: <two@gmail.com>\r\n",
            "Yes, we do.",
        );
        // In Budget's conversation only by Gmail's say: it names no
        // message it replies to.
        mbox += &message(
            "1008",
            "Fri Jan 09 10:00:00 +0000 2026",
            "Archived,Work",
            "5003",
            "From: Lee <lee@work.example>\r\nTo: sam@gmail.com\r\nSubject: Budget\r\n",
            "One more thing.",
        );
    }
    mbox
}

/// A Takeout export of Gmail, as a `.zip`.
fn export(extra: bool) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default();
    zip.start_file(
        "Takeout/Mail/All mail Including Spam and Trash.mbox",
        options,
    )
    .unwrap();
    zip.write_all(mbox(extra).as_bytes()).unwrap();
    zip.start_file("Takeout/Mail/User Settings/Filters.xml", options)
        .unwrap();
    zip.write_all(b"<feed/>").unwrap();
    zip.finish().unwrap().into_inner()
}

/// Puts an export in `person`'s My Drive, imports Gmail from it, and waits
/// for the import to end.
async fn import(server: &common::Server, person: UserId, name: &str, export: Vec<u8>) -> Import {
    let storage = &server.services.storage;
    let top = storage.top_folder(person).await.unwrap();
    let part = storage
        .create_file(top, name, &export[..])
        .await
        .unwrap()
        .id;
    let imports = server.services.takeout.clone();
    imports
        .start(person, &[part], &[Take::Product("mail".into())])
        .await
        .unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(imports.clone().run(async move {
        let _ = stopped.await;
    }));
    let import = loop {
        let latest = imports.list(person, 1).await.unwrap().remove(0);
        if !matches!(latest.state, State::Running | State::Canceling) {
            break latest;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let _ = stop.send(());
    running.await.unwrap();
    import
}

async fn report(server: &common::Server, id: ItemId) -> String {
    let mut text = String::new();
    server
        .services
        .storage
        .open_file(id)
        .await
        .unwrap()
        .read_to_string(&mut text)
        .await
        .unwrap();
    text
}

/// Each message's subject with where it is and what's said of it.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Kept {
    subject: String,
    boxes: BTreeSet<String>,
    seen: bool,
    starred: bool,
    category: Option<String>,
    received: String,
    came_from: BTreeSet<String>,
}

async fn kept(server: &common::Server, owner: UserId) -> Vec<Kept> {
    server
        .services
        .db
        .read(move |conn| {
            let names = |json: Option<String>| -> rusqlite::Result<BTreeSet<String>> {
                let ids: Vec<uuid::Uuid> = json
                    .map(|json| serde_json::from_str(&json).unwrap())
                    .unwrap_or_default();
                ids.iter()
                    .map(|id| {
                        conn.query_row(
                            "SELECT name FROM mail_mailboxes WHERE id = ?1",
                            [id],
                            |row| row.get(0),
                        )
                    })
                    .collect()
            };
            let mut statement = conn.prepare(
                "SELECT json_extract(m.details, '$.subject'), m.seen, m.starred, m.category,
                        m.received_at, m.came_from,
                        (SELECT json_group_array(b.name) FROM mail_placements p
                         JOIN mail_mailboxes b ON b.id = p.mailbox_id WHERE p.message_id = m.id)
                 FROM mail_messages m WHERE m.owner_id = ?1",
            )?;
            let rows = statement
                .query_map([owner.as_uuid()], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, String>(6)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut kept = Vec::new();
            for (subject, seen, starred, category, received, came_from, boxes) in rows {
                kept.push(Kept {
                    subject,
                    boxes: serde_json::from_str(&boxes).unwrap(),
                    seen,
                    starred,
                    category,
                    received,
                    came_from: names(came_from)?,
                });
            }
            kept.sort();
            Ok::<_, rusqlite::Error>(kept)
        })
        .await
        .unwrap()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// How many messages of each tab the sorter learned.
async fn learned(server: &common::Server, owner: UserId) -> Vec<(String, i64)> {
    server
        .services
        .db
        .read(move |conn| {
            conn.prepare(
                "SELECT tab, messages FROM mail_tab_counts WHERE owner_id = ?1 ORDER BY tab",
            )?
            .query_map([owner.as_uuid()], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn brings_gmail_with_its_labels_conversations_and_categories() {
    let server = common::start().await;
    let sam = server.sam;
    let first = import(&server, sam, "takeout-1.zip", export(false)).await;
    assert_eq!(first.state, State::Done, "{:?}", first.error);
    assert_eq!((first.items, first.done, first.part), (Some(1), 1, None));
    let text = report(&server, first.report.unwrap()).await;
    assert!(
        text.contains("- 6 messages from Gmail, in Mail\n"),
        "{text}"
    );

    // Gmail's categories taught the inbox's sorter, from mail Sam got
    // and kept: not what Sam sent, nor Spam or Trash.
    assert_eq!(
        learned(&server, sam).await,
        [
            ("primary".into(), 1),
            ("promotions".into(), 1),
            ("social".into(), 1)
        ]
    );

    let all = kept(&server, sam).await;
    let at = |day: u32, hour: u32| format!("2026-01-{day:02}T{hour:02}:00:00.000Z");
    assert_eq!(
        all,
        [
            Kept {
                subject: "Budget".into(),
                boxes: set(&["Archive", "Work", "Archive (Gmail)"]),
                seen: true,
                starred: true,
                category: None,
                received: at(6, 8),
                came_from: set(&[]),
            },
            Kept {
                subject: "Old plan".into(),
                boxes: set(&["Trash"]),
                seen: true,
                starred: false,
                category: None,
                received: at(7, 9),
                came_from: set(&["Archive", "Work"]),
            },
            Kept {
                subject: "Photos".into(),
                boxes: set(&["Inbox"]),
                seen: true,
                starred: false,
                category: Some("social".into()),
                received: at(8, 9),
                came_from: set(&[]),
            },
            Kept {
                subject: "Re: Winter sale".into(),
                boxes: set(&["Sent"]),
                seen: true,
                starred: false,
                category: None,
                received: at(5, 10),
                came_from: set(&[]),
            },
            Kept {
                subject: "Winter sale".into(),
                boxes: set(&["Inbox", "Trips/2026"]),
                seen: false,
                starred: false,
                category: Some("promotions".into()),
                received: at(5, 9),
                came_from: set(&[]),
            },
            Kept {
                subject: "You won".into(),
                boxes: set(&["Spam"]),
                seen: true,
                starred: false,
                category: Some("updates".into()),
                received: at(6, 9),
                came_from: set(&["Archive"]),
            },
        ]
    );
    // Labels nested in others come with them.
    let labels: BTreeSet<String> = server
        .store
        .mailboxes(sam)
        .await
        .unwrap()
        .into_iter()
        .filter(|mailbox| mailbox.role.is_none())
        .map(|mailbox| mailbox.name)
        .collect();
    assert_eq!(
        labels,
        set(&["Archive (Gmail)", "Trips", "Trips/2026", "Work"])
    );

    // The sale and the reply are one conversation, and the reply's text
    // has its line back as it was written.
    let inbox = server
        .store
        .mailbox(sam, accordion_mail::Role::Inbox)
        .await
        .unwrap();
    let sale = server
        .store
        .messages(sam, inbox, 10)
        .await
        .unwrap()
        .into_iter()
        .find(|message| message.flags.is_empty())
        .unwrap();
    let thread = server.store.thread(sam, sale.thread).await.unwrap();
    assert_eq!(thread.len(), 2);
    let reply = server.store.contents(thread[1].hash).await.unwrap();
    assert!(
        String::from_utf8(reply)
            .unwrap()
            .ends_with("Do you ship abroad?\r\nFrom the look of it, yes.\r\n")
    );
    // Nobody else got any of it.
    assert!(kept(&server, server.alex).await.is_empty());

    // A newer export brings only what's new, into the same conversation.
    let second = import(&server, sam, "takeout-2.zip", export(true)).await;
    assert_eq!(second.state, State::Done, "{:?}", second.error);
    let text = report(&server, second.report.unwrap()).await;
    assert!(
        text.contains("- 2 messages from Gmail, in Mail\n"),
        "{text}"
    );
    assert!(
        text.contains("6 messages were already here, so they were skipped."),
        "{text}"
    );
    assert_eq!(kept(&server, sam).await.len(), 8);
    assert_eq!(
        learned(&server, sam).await,
        [
            ("primary".into(), 3),
            ("promotions".into(), 1),
            ("social".into(), 1)
        ]
    );
    let thread = server.store.thread(sam, sale.thread).await.unwrap();
    assert_eq!(thread.len(), 3);
    let archive = server
        .store
        .mailbox(sam, accordion_mail::Role::Archive)
        .await
        .unwrap();
    let budget = server.store.messages(sam, archive, 10).await.unwrap();
    assert_eq!(budget.len(), 2);
    assert_eq!(budget[0].thread, budget[1].thread);

    // Every message was read as it came, and is on disk in the Maildir.
    server.settle().await;
    let read: i64 = server
        .services
        .db
        .read(|conn| {
            conn.query_row(
                "SELECT count(*) FROM mail_messages WHERE reader IS NOT NULL",
                [],
                |row| row.get(0),
            )
        })
        .await
        .unwrap();
    assert_eq!(read, 8);
    // One file for each mailbox a message is in: Budget is in three, and
    // the sale and the second Budget in two.
    assert_eq!(common::files(&server.maildir("sam")).len(), 12);
}

#[tokio::test]
async fn stops_when_theres_no_room_and_keeps_nothing_half_done() {
    let server = common::start().await;
    let sam = server.sam;
    let export = export(false);
    server
        .services
        .storage
        .set_quota(sam, Some(export.len() as u64 + 100))
        .await
        .unwrap();
    let import = import(&server, sam, "takeout.zip", export).await;
    assert_eq!(import.state, State::Failed);
    assert!(kept(&server, sam).await.is_empty());
}

/// An export of `count` plain messages.
fn many(count: u32) -> Vec<u8> {
    let mut mbox = String::new();
    for number in 0..count {
        mbox += &message(
            &(100_000 + number).to_string(),
            "Mon Jan 05 09:00:00 +0000 2026",
            "Inbox",
            &number.to_string(),
            &format!("From: Kim <kim@example.com>\r\nSubject: Number {number}\r\n"),
            &"Some words.\r\n".repeat(20),
        );
    }
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file("Takeout/Mail/All mail.mbox", SimpleFileOptions::default())
        .unwrap();
    zip.write_all(mbox.as_bytes()).unwrap();
    zip.finish().unwrap().into_inner()
}

#[tokio::test]
async fn cancels_partway_and_brings_the_rest_next_time() {
    let server = common::start().await;
    let sam = server.sam;
    let storage = &server.services.storage;
    let top = storage.top_folder(sam).await.unwrap();
    let export = many(20_000);
    let part = storage
        .create_file(top, "takeout.zip", &export[..])
        .await
        .unwrap()
        .id;
    let imports = server.services.takeout.clone();
    let id = imports
        .start(sam, &[part], &[Take::Product("mail".into())])
        .await
        .unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(imports.clone().run(async move {
        let _ = stopped.await;
    }));
    // Canceled once some messages are here, long before the end.
    loop {
        if !kept(&server, sam).await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    imports.cancel(sam, id).await.unwrap();
    let canceled = loop {
        let latest = imports.list(sam, 1).await.unwrap().remove(0);
        if !matches!(latest.state, State::Running | State::Canceling) {
            break latest;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let _ = stop.send(());
    running.await.unwrap();
    assert_eq!(canceled.state, State::Canceled);
    let brought = kept(&server, sam).await.len();
    assert!(brought > 0 && brought < 20_000, "{brought}");

    let again = import(&server, sam, "takeout-again.zip", export).await;
    assert_eq!(again.state, State::Done, "{:?}", again.error);
    assert_eq!(kept(&server, sam).await.len(), 20_000);
    let text = report(&server, again.report.unwrap()).await;
    let rest = format!("- {} messages from Gmail, in Mail\n", 20_000 - brought);
    assert!(text.contains(&rest), "{rest:?} isn't in:\n{text}");
}

/// How long a big export takes. Run it by hand, in a release build:
/// `cargo test --release --test import speed -- --ignored --nocapture`.
#[tokio::test]
#[ignore]
async fn speed() {
    let server = common::start().await;
    let count: u32 = 20_000;
    let mut mbox = String::new();
    for number in 0..count {
        mbox += &message(
            &(100_000 + number).to_string(),
            "Mon Jan 05 09:00:00 +0000 2026",
            if number % 3 == 0 {
                "Inbox,Unread"
            } else {
                "Archived,Work"
            },
            &(number / 4).to_string(),
            &format!(
                "From: Kim <kim@example.com>\r\nTo: sam@gmail.com\r\nSubject: Number {}\r\n",
                number / 4
            ),
            &"Some words in a message about nothing much at all.\r\n".repeat(30),
        );
    }
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file("Takeout/Mail/All mail.mbox", SimpleFileOptions::default())
        .unwrap();
    zip.write_all(mbox.as_bytes()).unwrap();
    let export = zip.finish().unwrap().into_inner();
    let started = std::time::Instant::now();
    let done = import(&server, server.sam, "takeout.zip", export).await;
    let took = started.elapsed();
    assert_eq!(done.state, State::Done, "{:?}", done.error);
    println!(
        "{count} messages ({} MB) in {took:?}: {:?} each",
        mbox.len() >> 20,
        took / count
    );
}
