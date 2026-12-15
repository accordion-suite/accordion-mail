//! Mail's API as the web app uses it: lists, conversations, changes and
//! undoing them, and what a message holds.

mod common;

use std::time::{Duration, UNIX_EPOCH};

use accordion_mail::{Flag, New, Role};
use accordion_types::{MessageId, UserId};
use axum::http::StatusCode;
use common::{Server, start};
use serde_json::{Value, json};

/// Delivers a message that arrived `minute` minutes into the test's day.
async fn at(server: &Server, owner: UserId, minute: u64, role: Role, text: &str) -> MessageId {
    let mailbox = server.store.mailbox(owner, role).await.unwrap();
    server
        .store
        .deliver(
            owner,
            text.as_bytes(),
            New {
                mailboxes: [mailbox].into(),
                received: Some(UNIX_EPOCH + Duration::from_secs(1_790_000_000 + minute * 60)),
                ..New::default()
            },
        )
        .await
        .unwrap()
}

fn letter(from: &str, id: &str, replies_to: &str, subject: &str) -> String {
    format!(
        "From: {from} <{}@example.com>\r\nTo: alex@example.org\r\nSubject: {subject}\r\n\
         Message-ID: <{id}>\r\nIn-Reply-To: <{replies_to}>\r\n\r\nThis is {id}.\r\n",
        from.to_lowercase()
    )
}

async fn rows(server: &Server, alex: &str, list: &str) -> Vec<Value> {
    let (status, page) = server
        .api(alex, "GET", &format!("/conversations?in={list}"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page["conversations"].as_array().unwrap().clone()
}

fn subjects(rows: &[Value]) -> Vec<&str> {
    rows.iter()
        .map(|row| row["subject"].as_str().unwrap())
        .collect()
}

async fn mailbox(server: &Server, alex: &str, name: &str) -> Value {
    let (status, found) = server.api(alex, "GET", "/mailboxes", None).await;
    assert_eq!(status, StatusCode::OK, "{found}");
    found["mailboxes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mailbox| mailbox["name"] == name)
        .unwrap_or_else(|| panic!("no {name} in {found}"))
        .clone()
}

async fn change(server: &Server, alex: &str, body: Value) -> Value {
    let (status, undo) = server.api(alex, "POST", "/changes", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{undo}");
    undo
}

/// A trip planned over three messages, the second of them Alex's own, and a
/// newsletter between them.
async fn trip(server: &mut Server) -> String {
    let owner = server.alex;
    at(
        server,
        owner,
        1,
        Role::Inbox,
        &letter("Kim", "1@x", "", "Trip"),
    )
    .await;
    at(
        server,
        owner,
        2,
        Role::Sent,
        &letter("Alex", "2@x", "1@x", "Re: Trip"),
    )
    .await;
    at(
        server,
        owner,
        3,
        Role::Inbox,
        &letter("News", "9@x", "", "Offers"),
    )
    .await;
    at(
        server,
        owner,
        4,
        Role::Inbox,
        &letter("Sam", "3@x", "2@x", "Re: Trip"),
    )
    .await;
    server.restart().await;
    server.settle().await;
    server.sign_in(owner).await
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_tell_of_whole_conversations() {
    let mut server = start().await;
    let alex = trip(&mut server).await;

    let inbox = rows(&server, &alex, "inbox").await;
    assert_eq!(subjects(&inbox), ["Trip", "Offers"]);
    let trip = &inbox[0];
    assert_eq!(trip["messages"], 3);
    assert_eq!(trip["preview"], "This is 3@x.");
    assert_eq!(trip["at"], "2026-09-21T14:17:20.000Z");
    let people: Vec<_> = trip["people"]
        .as_array()
        .unwrap()
        .iter()
        .map(|person| (person["name"].as_str().unwrap(), person["me"] == true))
        .collect();
    assert_eq!(people, [("Kim", false), ("Alex", true), ("Sam", false)]);
    assert_eq!(trip["to"], json!([]));
    let sent = rows(&server, &alex, "sent").await;
    assert_eq!(subjects(&sent), ["Trip"]);
    assert_eq!(sent[0]["to"], json!(["alex@example.org"]));
    assert_eq!(mailbox(&server, &alex, "Inbox").await["count"], 2);

    // Opening shows every message, and reading them is a change.
    let id = trip["id"].as_str().unwrap();
    let path = format!("/conversations/{id}?in=inbox");
    let (status, open) = server.api(&alex, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{open}");
    let messages = open["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0]["from"]["address"], "kim@example.com");
    assert_eq!(messages[1]["me"], true);
    change(
        &server,
        &alex,
        json!({ "in": "inbox", "conversations": [id], "change": "read" }),
    )
    .await;
    assert_eq!(mailbox(&server, &alex, "Inbox").await["count"], 1);
    assert_eq!(rows(&server, &alex, "inbox").await[0]["unread"], false);
}

#[tokio::test(flavor = "multi_thread")]
async fn long_lists_come_in_pages() {
    let mut server = start().await;
    let owner = server.alex;
    for n in 0..120 {
        let role = if n % 2 == 0 {
            Role::Inbox
        } else {
            Role::Archive
        };
        let id = at(
            &server,
            owner,
            n / 4,
            role,
            &letter("Kim", &format!("{n}@x"), "", &format!("No {n}")),
        )
        .await;
        server
            .store
            .flag(owner, &[id], &[Flag::Starred], &[])
            .await
            .unwrap();
    }
    server.restart().await;
    server.settle().await;
    let alex = server.sign_in(owner).await;
    for (list, total) in [("inbox", 60), ("starred", 120)] {
        let mut found: Vec<Value> = Vec::new();
        let mut after = String::new();
        loop {
            let path = format!("/conversations?in={list}{after}");
            let (status, page) = server.api(&alex, "GET", &path, None).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            found.extend(page["conversations"].as_array().unwrap().clone());
            match page["next"].as_str() {
                Some(next) => after = format!("&after={next}"),
                None => break,
            }
        }
        let dates: Vec<_> = found
            .iter()
            .map(|row| row["at"].as_str().unwrap())
            .collect();
        assert!(dates.is_sorted_by(|a, b| a >= b), "{dates:?}");
        let mut ids: Vec<_> = found
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), total, "{list}");
        assert_eq!(found.len(), total, "{list}");
    }
    let (status, _) = server
        .api(&alex, "GET", "/conversations?in=inbox&after=there", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Where everything is and how it's marked, to compare before and after.
async fn everything(server: &Server) -> Vec<(MessageId, Vec<String>, String)> {
    let mut all = Vec::new();
    let mailboxes = server.store.mailboxes(server.alex).await.unwrap();
    for mailbox in &mailboxes {
        for message in server
            .store
            .messages(server.alex, mailbox.id, 1000)
            .await
            .unwrap()
        {
            let names: Vec<String> = mailboxes
                .iter()
                .filter(|known| message.mailboxes.contains(&known.id))
                .map(|known| known.name.clone())
                .collect();
            all.push((message.id, names, format!("{:?}", message.flags)));
        }
    }
    all.sort();
    all.dedup();
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn every_change_can_be_undone() {
    let mut server = start().await;
    let alex = trip(&mut server).await;
    let (status, label) = server
        .api(
            &alex,
            "POST",
            "/labels",
            Some(json!({ "name": "House/Bills" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{label}");
    let label = label["id"].as_str().unwrap().to_owned();
    let trip = rows(&server, &alex, "inbox").await[0]["id"].clone();

    // Each change, the list it's made in, and where the conversation shows
    // after it.
    let cases: &[(&str, &str, &[&str], &[&str])] = &[
        ("read", "inbox", &["inbox", "sent"], &["archive"]),
        ("star", "inbox", &["inbox", "starred"], &[]),
        ("archive", "inbox", &["archive", "sent"], &["inbox"]),
        ("trash", "inbox", &["trash"], &["inbox", "sent", "archive"]),
        // Their own message isn't spam.
        ("spam", "inbox", &["spam", "sent"], &["inbox", "archive"]),
        ("label", "inbox", &["inbox", &label], &[]),
        ("move", "inbox", &[&label, "sent"], &["inbox", "archive"]),
        ("move", "sent", &[&label, "sent", "inbox"], &["archive"]),
    ];
    for (name, list, shown, hidden) in cases {
        let before = everything(&server).await;
        let body = json!({
            "in": list, "conversations": [trip], "change": name, "label": label,
        });
        let was = change(&server, &alex, body.clone()).await;
        assert_ne!(everything(&server).await, before, "{name} did nothing");
        for (lists, there) in [(shown, true), (hidden, false)] {
            for list in *lists {
                let found = rows(&server, &alex, list).await;
                let is_there = found.iter().any(|row| row["id"] == trip);
                assert_eq!(is_there, there, "after {name}, in {list}");
            }
        }
        let (status, _) = server.api(&alex, "POST", "/changes/undo", Some(was)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(everything(&server).await, before, "undoing {name}");
    }

    // Back out of Trash without undo, to where everything was.
    let before = everything(&server).await;
    let body =
        |list: &str, change: &str| json!({ "in": list, "conversations": [trip], "change": change });
    change(&server, &alex, body("inbox", "trash")).await;
    change(&server, &alex, body("trash", "restore")).await;
    assert_eq!(everything(&server).await, before);

    // A starred conversation has one star, on its newest message, and
    // taking it off takes every one off.
    change(&server, &alex, body("inbox", "star")).await;
    let stars = change(&server, &alex, body("inbox", "unstar")).await;
    assert_eq!(stars["was"].as_array().unwrap().len(), 1);

    // Deleting for good is only for Trash and Spam.
    let (status, error) = server
        .api(&alex, "POST", "/changes", Some(body("inbox", "delete")))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    change(&server, &alex, body("inbox", "trash")).await;
    change(&server, &alex, body("trash", "delete")).await;
    assert!(rows(&server, &alex, "trash").await.is_empty());
    let (status, _) = server
        .api(
            &alex,
            "GET",
            &format!("/conversations/{}?in=inbox", trip.as_str().unwrap()),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(subjects(&rows(&server, &alex, "inbox").await), ["Offers"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_deleted_message_leaves_its_conversation() {
    let mut server = start().await;
    let alex = trip(&mut server).await;
    let id = rows(&server, &alex, "inbox").await[0]["id"].clone();
    let path = |list: &str| format!("/conversations/{}?in={list}", id.as_str().unwrap());
    let (_, open) = server.api(&alex, "GET", &path("inbox"), None).await;
    let last = open["messages"][2]["id"].clone();
    change(
        &server,
        &alex,
        json!({ "in": "inbox", "messages": [last], "change": "trash" }),
    )
    .await;
    for (list, messages) in [("inbox", 2), ("trash", 1)] {
        let (_, open) = server.api(&alex, "GET", &path(list), None).await;
        assert_eq!(
            open["messages"].as_array().unwrap().len(),
            messages,
            "{list}"
        );
    }
    // It's as new as the newest message that's still in the list.
    assert_eq!(
        subjects(&rows(&server, &alex, "inbox").await),
        ["Offers", "Trip"]
    );
    let (status, _) = server.api(&alex, "DELETE", "/trash", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(rows(&server, &alex, "trash").await.is_empty());
    assert_eq!(rows(&server, &alex, "inbox").await.len(), 2);
}

const WITH_FILES: &str = "From: Kim <kim@example.com>\r\nSubject: Map\r\n\
     Content-Type: multipart/mixed; boundary=m\r\n\r\n\
     --m\r\nContent-Type: multipart/related; boundary=r\r\n\r\n\
     --r\r\nContent-Type: text/html\r\n\r\n\
     <p onclick=\"alert(1)\">See <img src=\"cid:dot@x\"><img src=\"https://spy.example/p\"></p>\
     <script>alert(1)</script>\r\n\
     --r\r\nContent-Type: image/gif\r\nContent-ID: <dot@x>\r\n\r\nGIF89a\r\n--r--\r\n\
     --m\r\nContent-Type: text/html; name=\"../map.html\"\r\n\
     Content-Disposition: attachment\r\n\r\n<script>alert(2)</script>\r\n\
     --m\r\nContent-Type: message/rfc822\r\n\r\nSubject: Inside\r\n\r\nHi\r\n--m--\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn a_message_shows_safely_and_its_files_download() {
    let mut server = start().await;
    let id = server.deliver(server.alex, WITH_FILES).await;
    server.restart().await;
    server.settle().await;
    let alex = server.sign_in(server.alex).await;

    let inbox = rows(&server, &alex, "inbox").await;
    assert_eq!(inbox[0]["attachments"], true);
    let thread = inbox[0]["id"].as_str().unwrap();
    let path = format!("/conversations/{thread}?in=inbox");
    let (_, open) = server.api(&alex, "GET", &path, None).await;
    let files = open["messages"][0]["attachments"].as_array().unwrap();
    // The picture in the text isn't listed again.
    assert_eq!(files.len(), 2, "{files:?}");

    let get = async |path: &str| {
        server
            .send(Some(&alex), "GET", &format!("/messages/{id}{path}"), None)
            .await
    };
    let (status, headers, page) = get("/page").await;
    let page = String::from_utf8(page).unwrap();
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page.contains("data-blocked=\"1\""), "{page}");
    assert!(page.contains("class=\"plain\""), "{page}");
    assert!(!page.contains("alert") && !page.contains("spy"), "{page}");
    let policy = headers["content-security-policy"].to_str().unwrap();
    assert!(policy.starts_with("default-src 'none'"), "{policy}");
    assert!(
        policy.contains("sandbox") && !policy.contains("allow-scripts"),
        "{policy}"
    );

    // Its own picture, at the address the page gives.
    let picture = page
        .split("src=\"parts/")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let (status, headers, bytes) = get(&format!("/parts/{picture}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "image/gif");
    assert_eq!(bytes, b"GIF89a");

    // A web page is only ever downloaded, under a name that stays put, even
    // when asked to be shown.
    let part = &files[0]["part"];
    let (status, headers, bytes) = get(&format!("/parts/{part}?show=1")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "application/octet-stream");
    assert_eq!(headers["content-security-policy"], "sandbox");
    let name = headers["content-disposition"].to_str().unwrap();
    assert!(
        name.starts_with("attachment; filename=\"_map.html\""),
        "{name}"
    );
    assert_eq!(bytes, b"<script>alert(2)</script>");
    // A message inside a message is whole.
    let (_, headers, bytes) = get(&format!("/parts/{}", files[1]["part"])).await;
    assert!(
        headers["content-disposition"]
            .to_str()
            .unwrap()
            .contains("Message.eml")
    );
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        "Subject: Inside\r\n\r\nHi"
    );
    let (status, _, _) = get("/parts/99").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, headers, bytes) = get("/original").await;
    assert_eq!(bytes, WITH_FILES.as_bytes());
    assert!(
        headers["content-disposition"]
            .to_str()
            .unwrap()
            .contains("Map.eml")
    );

    // Into My Drive, twice.
    for name in ["_map.html", "_map (2).html"] {
        let path = format!("/messages/{id}/parts/{part}/save");
        let (status, saved) = server.api(&alex, "POST", &path, None).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["name"], name);
        let item = saved["id"].as_str().unwrap().parse().unwrap();
        let mut file = server.services.storage.open_file(item).await.unwrap();
        let mut bytes = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut file, &mut bytes)
            .await
            .unwrap();
        assert_eq!(bytes, b"<script>alert(2)</script>");
    }
}

/// Every address, as someone else and signed out. `{…}` is Alex's.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_reaches_anyone_elses_mail() {
    let mut server = start().await;
    let message = server.deliver(server.alex, WITH_FILES).await;
    let label = server.store.make_label(server.alex, "Trips").await.unwrap();
    server.restart().await;
    server.settle().await;
    server.store.mailboxes(server.sam).await.unwrap();
    let sam = server.sign_in(server.sam).await;
    let kept = server.store.message(server.alex, message).await.unwrap();
    let thread = kept.thread;
    let (_, read) = server.read(server.alex, message).await;
    let part = read
        .attachments
        .iter()
        .find(|file| !file.shown)
        .unwrap()
        .part;
    let before = everything(&server).await;

    let was =
        json!({ "was": [{ "id": message, "mailboxes": [label], "seen": true, "starred": true }] });
    let by_thread =
        |change: &str| json!({ "in": "inbox", "conversations": [thread], "change": change });
    let cases = [
        (
            "PATCH",
            format!("/labels/{label}"),
            Some(json!({ "name": "Mine" })),
            "/labels/{id}",
        ),
        ("DELETE", format!("/labels/{label}"), None, "/labels/{id}"),
        (
            "GET",
            format!("/conversations?in={label}"),
            None,
            "/conversations",
        ),
        (
            "GET",
            format!("/conversations/{thread}?in=inbox"),
            None,
            "/conversations/{id}",
        ),
        (
            "GET",
            format!("/conversations/{thread}?in={label}"),
            None,
            "/conversations/{id}",
        ),
        (
            "POST",
            "/changes".into(),
            Some(by_thread("trash")),
            "/changes",
        ),
        (
            "POST",
            "/changes".into(),
            Some(by_thread("delete")),
            "/changes",
        ),
        (
            "POST",
            "/changes".into(),
            Some(json!({ "in": "inbox", "messages": [message], "change": "star" })),
            "/changes",
        ),
        ("POST", "/changes/undo".into(), Some(was), "/changes/undo"),
        (
            "GET",
            format!("/messages/{message}/page"),
            None,
            "/messages/{id}/page",
        ),
        (
            "GET",
            format!("/messages/{message}/pictures/0"),
            None,
            "/messages/{id}/pictures/{place}",
        ),
        (
            "GET",
            format!("/messages/{message}/original"),
            None,
            "/messages/{id}/original",
        ),
        (
            "GET",
            format!("/messages/{message}/parts/{part}"),
            None,
            "/messages/{id}/parts/{part}",
        ),
        (
            "POST",
            format!("/messages/{message}/parts/{part}/save"),
            None,
            "/messages/{id}/parts/{part}/save",
        ),
    ];
    for (method, path, body, _) in &cases {
        let (status, _, reply) = server.send(Some(&sam), method, path, body.as_ref()).await;
        let reply = String::from_utf8_lossy(&reply).into_owned();
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {reply}");
        let (status, _, _) = server.send(None, method, path, body.as_ref()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    // These are each person's own.
    for (method, path) in [
        ("GET", "/mailboxes"),
        ("GET", "/conversations?in=inbox"),
        ("DELETE", "/trash"),
        ("DELETE", "/spam"),
        ("GET", "/filter"),
        ("DELETE", "/filter"),
        ("GET", "/picture-senders"),
        ("DELETE", "/picture-senders/alex@example.com"),
    ] {
        let (status, _, _) = server.send(None, method, path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        let (status, _, reply) = server.send(Some(&sam), method, path, None).await;
        assert!(status.is_success(), "{method} {path}");
        assert!(!String::from_utf8_lossy(&reply).contains(&thread.to_string()));
    }
    assert_eq!(everything(&server).await, before);

    // A new address needs a case here.
    let routes = include_str!("../src/api.rs");
    let own = ["/mailboxes", "/labels", "/trash", "/spam"];
    for route in routes
        .lines()
        .filter_map(|line| line.trim().strip_prefix(".route(\"")?.split('"').next())
    {
        assert!(
            own.contains(&route) || cases.iter().any(|case| case.3 == route),
            "Add a case for {route}, saying who may use it."
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_reach_open_browsers() {
    let mut server = start().await;
    let alex = trip(&mut server).await;
    let live = server.services.live.clone();
    let (stop, mut stopped) = tokio::sync::watch::channel(false);
    let running = tokio::spawn(live.clone().run(async move {
        let _ = stopped.changed().await;
    }));
    let mut mine = live.open(server.alex, None);
    let mut theirs = live.open(server.sam, None);
    let id = rows(&server, &alex, "inbox").await[0]["id"].clone();
    change(
        &server,
        &alex,
        json!({ "in": "inbox", "conversations": [id], "change": "archive" }),
    )
    .await;
    let hint = tokio::time::timeout(Duration::from_secs(10), mine.next())
        .await
        .expect("a hint")
        .unwrap();
    assert_eq!(hint.kind, "mail");
    let other = tokio::time::timeout(Duration::from_millis(500), theirs.next()).await;
    assert!(other.is_err(), "{other:?}");
    stop.send_replace(true);
    running.await.unwrap();
}
