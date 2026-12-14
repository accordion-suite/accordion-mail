//! Finding messages by their words and by what they are, and the bell.

mod common;

use std::time::{Duration, UNIX_EPOCH};

use accordion_core::storage::LeaveFiles;
use accordion_mail::{Flag, New, Role};
use accordion_types::{MessageId, UserId};
use axum::http::StatusCode;
use common::{Server, start};
use serde_json::{Value, json};

/// A message to keep, as the test says it.
struct Letter<'a> {
    from: &'a str,
    to: &'a str,
    id: &'a str,
    replies_to: &'a str,
    subject: &'a str,
    html: &'a str,
    file: Option<&'a str>,
}

const PLAIN: Letter<'_> = Letter {
    from: "Kim Park <kim@example.com>",
    to: "Alex <alex@home.example.com>",
    id: "",
    replies_to: "",
    subject: "",
    html: "",
    file: None,
};

impl Letter<'_> {
    fn write(&self) -> String {
        let file = self.file.map_or(String::new(), |name| {
            format!(
                "--b\r\nContent-Type: application/pdf; name=\"{name}\"\r\n\
                 Content-Disposition: attachment; filename=\"{name}\"\r\n\r\nPDF\r\n"
            )
        });
        format!(
            "From: {}\r\nTo: {}\r\nSubject: {}\r\nMessage-ID: <{}>\r\nIn-Reply-To: <{}>\r\n\
             Content-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{}\r\n{file}--b--\r\n",
            self.from, self.to, self.subject, self.id, self.replies_to, self.html
        )
    }
}

/// Keeps a message that arrived `day` days into the test's month.
async fn keep(
    server: &Server,
    owner: UserId,
    day: u64,
    role: Role,
    letter: Letter<'_>,
) -> MessageId {
    let mailbox = server.store.mailbox(owner, role).await.unwrap();
    let new = New {
        mailboxes: [mailbox].into(),
        // September 1, 2026, at noon UTC.
        received: Some(UNIX_EPOCH + Duration::from_secs(1_788_264_000 + day * 86_400)),
        ..New::default()
    };
    server
        .store
        .deliver(owner, letter.write().as_bytes(), new)
        .await
        .unwrap()
}

/// Mail about a house, a trip, and a party, over a month.
async fn month(server: &mut Server) -> String {
    let alex = server.alex;
    let house = Letter {
        id: "1@x",
        subject: "The house",
        html: "<style>.x{color:crimson}</style><p>The mort<b>gage</b> papers are ready.</p>",
        file: Some("Contract 2026.pdf"),
        ..PLAIN
    };
    keep(server, alex, 1, Role::Inbox, house).await;
    let trip = Letter {
        from: "Sam Rivera <sam@home.example.com>",
        id: "2@x",
        subject: "Trip",
        html: "<p>Shall we go to the café by the lake?</p>",
        ..PLAIN
    };
    keep(server, alex, 2, Role::Inbox, trip).await;
    let answer = Letter {
        from: "Alex <alex@home.example.com>",
        to: "Sam Rivera <sam@home.example.com>",
        id: "3@x",
        replies_to: "2@x",
        subject: "Re: Trip",
        html: "<p>Yes, and the mountains after.</p>",
        ..PLAIN
    };
    keep(server, alex, 3, Role::Sent, answer).await;
    let party = Letter {
        from: "Lee Sam <lee.sam@home.example.com>",
        id: "4@x",
        subject: "Party at the lake",
        html: "<p>Bring a cake.</p>",
        ..PLAIN
    };
    keep(server, alex, 4, Role::Inbox, party).await;
    let offer = Letter {
        id: "5@x",
        subject: "Cheap mortgage",
        html: "<p>Click here</p>",
        ..PLAIN
    };
    keep(server, alex, 5, Role::Spam, offer).await;
    let secret = Letter {
        id: "6@x",
        subject: "Sam's mortgage",
        ..PLAIN
    };
    keep(server, server.sam, 6, Role::Inbox, secret).await;
    server.restart().await;
    server.settle().await;
    server.sign_in(alex).await
}

async fn found(server: &Server, bearer: &str, query: &str) -> Vec<Value> {
    let path = format!("/conversations?{query}");
    let (status, page) = server.api(bearer, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{query}: {page}");
    page["conversations"].as_array().unwrap().clone()
}

async fn subjects(server: &Server, bearer: &str, query: &str) -> Vec<String> {
    found(server, bearer, query)
        .await
        .iter()
        .map(|row| row["subject"].as_str().unwrap().to_owned())
        .collect()
}

/// What a row shows of where the words matched, with those in brackets.
fn line(row: &Value) -> Option<String> {
    let pieces = row["found"]["line"].as_array()?;
    let piece = |piece: &Value| {
        let text = piece["text"].as_str().unwrap().to_owned();
        match piece["matched"] == true {
            true => format!("[{text}]"),
            false => text,
        }
    };
    Some(pieces.iter().map(piece).collect::<String>().trim().into())
}

#[tokio::test(flavor = "multi_thread")]
async fn finds_words_anywhere_in_a_message() {
    let mut server = start().await;
    let alex = month(&mut server).await;

    for (words, expected) in [
        // In the text, across a tag, and whatever its case.
        ("MORTGAGE", vec!["The house"]),
        ("cafe", vec!["Trip"]),
        // The start of the last word, as it's typed.
        ("mount", vec!["Trip"]),
        ("moun+papers", vec![]),
        // In a name, an address, a file's name, and a subject.
        ("park", vec!["The house"]),
        ("example.com+rivera", vec!["Trip"]),
        ("contract", vec!["The house"]),
        // Each word somewhere, and a phrase in order.
        ("lake+sam", vec!["Party at the lake", "Trip"]),
        ("%22the+lake%22", vec!["Party at the lake", "Trip"]),
        ("%22lake+the%22", vec![]),
        // Not what a page hides, and nothing taken as a command.
        ("crimson", vec![]),
        ("NOT+trip", vec![]),
        ("subject:trip", vec![]),
    ] {
        let query = format!("in=all&q={words}");
        assert_eq!(subjects(&server, &alex, &query).await, expected, "{words}");
    }

    // A row shows where the words are, unless it does anyway.
    let house = &found(&server, &alex, "in=all&q=mortgage").await[0];
    assert_eq!(line(house).unwrap(), "The [mortgage] papers are ready.");
    assert_eq!(house["inbox"], true);
    let house = &found(&server, &alex, "in=all&q=contract").await[0];
    assert_eq!(line(house).unwrap(), "[Contract] 2026.pdf");
    let party = &found(&server, &alex, "in=all&q=party").await[0];
    assert_eq!(line(party), None);

    // A conversation shows whole, at its newest message with the words.
    let trip = &found(&server, &alex, "in=all&q=lake").await[1];
    assert_eq!(trip["messages"], 2);
    assert_eq!(trip["at"], "2026-09-03T12:00:00.000Z");
    let path = format!("/conversations/{}?in=all", trip["id"].as_str().unwrap());
    let (_, open) = server.api(&alex, "GET", &path, None).await;
    assert_eq!(trip["found"]["message"], open["messages"][0]["id"]);

    // Spam is only looked through when asked, and each list only for its
    // own.
    let spam = subjects(&server, &alex, "in=spam&q=mortgage").await;
    assert_eq!(spam, ["Cheap mortgage"]);
    assert_eq!(
        subjects(&server, &alex, "in=sent&q=mountains").await,
        ["Trip"]
    );
    assert!(
        subjects(&server, &alex, "in=inbox&q=mountains")
            .await
            .is_empty()
    );
    let sam = server.sign_in(server.sam).await;
    assert_eq!(
        subjects(&server, &sam, "in=all&q=mortgage").await,
        ["Sam's mortgage"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn narrows_by_what_messages_are() {
    let mut server = start().await;
    let alex = month(&mut server).await;
    let inbox = found(&server, &alex, "in=inbox").await;
    let trip = json!({ "in": "inbox", "conversations": [inbox[1]["id"]], "change": "read" });
    server.api(&alex, "POST", "/changes", Some(trip)).await;
    let party = json!({ "in": "inbox", "conversations": [inbox[0]["id"]], "change": "star" });
    server.api(&alex, "POST", "/changes", Some(party)).await;

    let all = ["Party at the lake", "Trip", "The house"];
    assert_eq!(subjects(&server, &alex, "in=all").await, all);
    for (query, expected) in [
        (
            "in=inbox&unread=true",
            &["Party at the lake", "The house"][..],
        ),
        ("in=inbox&starred=true", &["Party at the lake"]),
        ("in=inbox&files=true", &["The house"]),
        ("in=all&unread=true&files=true", &["The house"]),
        // Exactly the person with that address, or anyone by that name.
        ("in=all&from=sam@home.example.com", &["Trip"]),
        ("in=all&from=SAM@Home.example.com", &["Trip"]),
        ("in=all&from=sam", &["Party at the lake", "Trip"]),
        ("in=all&from=sam+riv", &["Trip"]),
        ("in=all&to=sam@home.example.com", &["Trip"]),
        ("in=all&to=kim", &[]),
        ("in=all&from=kim&q=papers", &["The house"]),
        // Nothing to look for is no filter.
        ("in=all&from=%20&q=%22", &all),
        (
            "in=all&since=2026-09-03T00:00:00.000Z",
            &["Party at the lake", "Trip"],
        ),
        ("in=all&until=2026-09-03T12:00:00.000Z", &["The house"][..]),
        (
            "in=inbox&since=2026-09-02T12:00:00.000Z&until=2026-09-05T12:00:00.000Z",
            &["Trip", "The house"][..],
        ),
    ] {
        assert_eq!(subjects(&server, &alex, query).await, expected, "{query}");
    }
    for bad in ["yesterday", "2026-09-03", "2026-09-03T00:00:00.000%2B"] {
        let path = format!("/conversations?in=all&since={bad}");
        let (status, _) = server.api(&alex, "GET", &path, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // Another person's label isn't there, even when nothing matches.
    let label = server.store.make_label(server.sam, "Mine").await.unwrap();
    let path = format!("/conversations?in={label}&q=nothing");
    let (status, _) = server.api(&alex, "GET", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Every conversation a search finds, a page at a time.
async fn pages(server: &Server, bearer: &str, query: &str) -> (usize, Vec<Value>) {
    let (mut count, mut rows) = (0, Vec::new());
    let mut after = String::new();
    loop {
        let path = format!("/conversations?{query}{after}");
        let (status, page) = server.api(bearer, "GET", &path, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        rows.extend(page["conversations"].as_array().unwrap().clone());
        count += 1;
        match page["next"].as_str() {
            Some(next) => after = format!("&after={next}"),
            None => return (count, rows),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn long_searches_come_in_pages() {
    let mut server = start().await;
    // Sixty conversations of two messages, so most have an older message
    // on a page after the newest one's.
    for day in 0..120 {
        let (id, first) = (format!("{day}@x"), format!("{}@x", day % 60));
        let subject = format!("Plan {}", day % 60);
        let letter = Letter {
            id: &id,
            replies_to: if day < 60 { "" } else { &first },
            subject: &subject,
            html: "Cake",
            ..PLAIN
        };
        keep(&server, server.alex, day, Role::Inbox, letter).await;
    }
    server.restart().await;
    server.settle().await;
    let alex = server.sign_in(server.alex).await;
    for query in ["in=all&q=cake", "in=inbox&unread=true", "in=all"] {
        let (count, rows) = pages(&server, &alex, query).await;
        assert_eq!(count, 2, "{query}");
        let expected: Vec<String> = (0..60).rev().map(|one| format!("Plan {one}")).collect();
        let got: Vec<&str> = rows
            .iter()
            .map(|row| row["subject"].as_str().unwrap())
            .collect();
        assert_eq!(got, expected, "{query}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_index_follows_what_changes() {
    let mut server = start().await;
    let alex = month(&mut server).await;

    // A draft is found by what it says now.
    let draft = json!({ "subject": "Garden", "html": "<p>Tulips</p>", "text": "Tulips" });
    let (_, saved) = server.api(&alex, "POST", "/drafts", Some(draft)).await;
    server.settle().await;
    assert_eq!(
        subjects(&server, &alex, "in=all&q=tulips").await,
        ["Garden"]
    );
    let path = format!("/drafts/{}", saved["id"].as_str().unwrap());
    let words = json!({ "version": 1, "subject": "Garden", "html": "Roses", "text": "Roses" });
    server.api(&alex, "PUT", &path, Some(words)).await;
    server.settle().await;
    assert!(subjects(&server, &alex, "in=all&q=tulips").await.is_empty());
    assert_eq!(subjects(&server, &alex, "in=all&q=roses").await, ["Garden"]);
    server.api(&alex, "DELETE", &path, None).await;
    server.settle().await;
    assert!(subjects(&server, &alex, "in=all&q=roses").await.is_empty());
    assert_eq!(indexed(&server).await, 6);

    // Deleting an account takes its words along.
    server
        .services
        .storage
        .remove_owner(server.sam, LeaveFiles::Delete)
        .await
        .unwrap();
    server
        .services
        .identity
        .delete_member(server.sam)
        .await
        .unwrap();
    server.restart().await;
    server.settle().await;
    for _ in 0..100 {
        if indexed(&server).await == 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(indexed(&server).await, 5);

    // The index is only a cache, so an emptied one fills again.
    let cache = server.dir.path().join("cache/mail-search.db");
    assert!(cache.exists());
    server.stop_mail().await;
    let connection = accordion_core::db::rusqlite::Connection::open(&cache).unwrap();
    connection
        .execute_batch("DELETE FROM messages; DELETE FROM words;")
        .unwrap();
    drop(connection);
    server.start_mail().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    server.settle().await;
    assert_eq!(
        subjects(&server, &alex, "in=all&q=mortgage").await,
        ["The house"]
    );
}

/// How many messages the index has.
async fn indexed(server: &Server) -> i64 {
    let path = server.dir.path().join("cache/mail-search.db");
    let connection = accordion_core::db::rusqlite::Connection::open(path).unwrap();
    connection
        .query_row("SELECT count(*) FROM words", [], |row| row.get(0))
        .unwrap()
}

async fn send(server: &Server, bearer: &str, to: &[&str], subject: &str) {
    let to: Vec<Value> = to
        .iter()
        .map(|address| json!({ "name": null, "address": address }))
        .collect();
    let draft = json!({ "to": to, "subject": subject, "html": "Hi", "text": "Hi" });
    let (status, saved) = server.api(bearer, "POST", "/drafts", Some(draft)).await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    let version = json!({ "version": saved["version"] });
    let (status, sent) = server.api(bearer, "POST", &path, Some(version)).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
}

/// Waits until `bearer`'s bell has `count` conversations.
async fn bell(server: &Server, bearer: &str, count: usize) -> Vec<Value> {
    let mut last = Value::Null;
    for _ in 0..200 {
        let (status, found) = server.api(bearer, "GET", "/bell", None).await;
        assert_eq!(status, StatusCode::OK, "{found}");
        if found.as_array().unwrap().len() == count {
            return found.as_array().unwrap().clone();
        }
        last = found;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the bell never had {count}: {last}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bell_rings_until_mail_is_read() {
    const SAM: &str = "sam@home.example.com";
    const ALEX: &str = "alex@home.example.com";
    let server = start().await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;

    // Only whoever gets it hears, even when the sender is one of them.
    send(&server, &alex, &[SAM, ALEX], "Dinner").await;
    let ringing = bell(&server, &sam, 1).await;
    assert_eq!(ringing[0]["subject"], "Dinner");
    assert_eq!(ringing[0]["from"]["address"], ALEX);
    assert_eq!(ringing[0]["seen"], false);
    assert!(bell(&server, &alex, 0).await.is_empty());

    // Opening the bell sees it, and only for whoever opened it.
    let dinner = json!({ "messages": ringing[0]["messages"] });
    for (bearer, seen) in [(&alex, false), (&sam, true)] {
        let path = "/bell/seen";
        let (status, _) = server.api(bearer, "POST", path, Some(dinner.clone())).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(bell(&server, &sam, 1).await[0]["seen"], seen);
    }

    // Reading it ends it, even if it's marked unread after.
    let conversation = &ringing[0]["conversation"];
    for change in ["read", "unread"] {
        let body = json!({ "in": "inbox", "conversations": [conversation], "change": change });
        server.api(&sam, "POST", "/changes", Some(body)).await;
        bell(&server, &sam, 0).await;
    }

    // Taking one out leaves it unread, and one that's archived goes.
    send(&server, &alex, &[SAM], "Lunch").await;
    let lunch = bell(&server, &sam, 1).await.remove(0);
    send(&server, &alex, &[SAM], "Tea").await;
    let tea = bell(&server, &sam, 2).await.remove(0);
    assert_eq!(tea["subject"], "Tea");
    let body = json!({ "messages": lunch["messages"] });
    server
        .api(&alex, "POST", "/bell/remove", Some(body.clone()))
        .await;
    bell(&server, &sam, 2).await;
    server.api(&sam, "POST", "/bell/remove", Some(body)).await;
    assert_eq!(bell(&server, &sam, 1).await[0]["subject"], "Tea");
    let id: MessageId = lunch["messages"][0].as_str().unwrap().parse().unwrap();
    let message = server.store.message(server.sam, id).await.unwrap();
    assert!(!message.flags.contains(&Flag::Seen));
    let body =
        json!({ "in": "inbox", "conversations": [tea["conversation"]], "change": "archive" });
    server.api(&sam, "POST", "/changes", Some(body)).await;
    bell(&server, &sam, 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn people_and_files_are_what_they_seem() {
    let mut server = start().await;
    // The server had another name when Sam wrote this.
    server
        .services
        .db
        .write(|tx| {
            tx.execute(
                "INSERT INTO mail_hosts (name, since) VALUES ('old.example.org', '2026')",
                [],
            )
        })
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap();
    let old = Letter {
        from: "Sam <sam@old.example.org>",
        id: "1@x",
        subject: "Before",
        ..PLAIN
    };
    keep(&server, server.alex, 1, Role::Inbox, old).await;
    // A picture in the text isn't an attachment.
    let picture = "From: Kim <kim@example.com>\r\nSubject: Sunset\r\n\
         Content-Type: multipart/related; boundary=b\r\n\r\n\
         --b\r\nContent-Type: text/html\r\n\r\n<img src=\"cid:p@x\">\r\n\
         --b\r\nContent-Type: image/png; name=sky.png\r\nContent-ID: <p@x>\r\n\r\nPNG\r\n--b--\r\n";
    server.deliver(server.alex, picture).await;
    server.restart().await;
    server.settle().await;
    let alex = server.sign_in(server.alex).await;
    for (query, expected) in [
        ("from=sam@home.example.com", &["Before"][..]),
        ("from=sam@elsewhere.example.org", &[]),
        ("files=true", &[]),
        ("q=sky", &[]),
        ("q=sunset", &["Sunset"]),
    ] {
        let query = format!("in=all&{query}");
        assert_eq!(subjects(&server, &alex, &query).await, expected, "{query}");
    }
}
