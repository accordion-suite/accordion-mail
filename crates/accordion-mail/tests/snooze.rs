//! Snoozing conversations: away from the Inbox until a time, then back at
//! the top, unread.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::{Server, files, start};
use serde_json::{Value, json};

async fn ok(server: &Server, bearer: &str, method: &str, path: &str, body: Option<Value>) -> Value {
    let (status, answer) = server.api(bearer, method, path, body).await;
    assert!(status.is_success(), "{method} {path}: {status} {answer}");
    answer
}

async fn list(server: &Server, bearer: &str, list: &str) -> Vec<Value> {
    let found = ok(
        server,
        bearer,
        "GET",
        &format!("/conversations?in={list}"),
        None,
    )
    .await;
    found["conversations"].as_array().unwrap().clone()
}

fn subjects(rows: &[Value]) -> Vec<&str> {
    rows.iter()
        .map(|row| row["subject"].as_str().unwrap())
        .collect()
}

/// Waits until `list`'s subjects are `wanted`, in order.
async fn shows(server: &Server, bearer: &str, name: &str, wanted: &[&str]) -> Vec<Value> {
    let mut found = Vec::new();
    for _ in 0..300 {
        found = list(server, bearer, name).await;
        if subjects(&found) == wanted {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{name} shows {:?}, not {wanted:?}", subjects(&found));
}

/// A time `seconds` from now, as a browser writes one.
async fn soon(server: &Server, seconds: f64) -> String {
    server
        .services
        .db
        .read(move |conn| {
            conn.query_row(
                "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)",
                [format!("{seconds:+} seconds")],
                |row| row.get(0),
            )
        })
        .await
        .unwrap()
}

fn letter(subject: &str, id: &str, replies_to: Option<&str>) -> String {
    let replies = replies_to
        .map(|to| format!("In-Reply-To: <{to}>\r\n"))
        .unwrap_or_default();
    format!(
        "From: Kim <kim@example.org>\r\nTo: sam@home.example.com\r\nSubject: {subject}\r\n\
         Message-ID: <{id}>\r\n{replies}\r\nAbout {subject}.\r\n"
    )
}

fn snooze(list: &str, row: &Value, until: &str) -> Value {
    json!({ "in": list, "conversations": [row["id"]], "change": "snooze", "until": until })
}

/// The files in one of Sam's Maildir folders.
fn in_folder(server: &Server, folder: &str) -> Vec<String> {
    let dir = server.maildir("sam").join(folder).join("cur");
    if !dir.exists() {
        return Vec::new();
    }
    files(&dir)
}

#[tokio::test]
async fn a_snoozed_conversation_comes_back_at_the_top_unread() {
    let mut server = start().await;
    let sam = server.sign_in(server.sam).await;
    server
        .deliver(server.sam, &letter("Lunch", "lunch@x", None))
        .await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    server
        .deliver(server.sam, &letter("News", "news@x", None))
        .await;
    server.restart().await;
    let rows = shows(&server, &sam, "inbox", &["News", "Lunch"]).await;
    let lunch = rows[1].clone();
    let read = json!({ "in": "inbox", "conversations": [lunch["id"]], "change": "read" });
    ok(&server, &sam, "POST", "/changes", Some(read)).await;

    // Times that are past or too far ahead, single messages, and no time.
    for until in [
        soon(&server, -60.0).await,
        soon(&server, 367.0 * 86400.0).await,
    ] {
        let (status, said) = server
            .api(
                &sam,
                "POST",
                "/changes",
                Some(snooze("inbox", &lunch, &until)),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{said}");
    }
    let message = ok(
        &server,
        &sam,
        "GET",
        &format!("/conversations/{}?in=inbox", lunch["id"].as_str().unwrap()),
        None,
    )
    .await["messages"][0]["id"]
        .clone();
    let one = json!({ "in": "inbox", "messages": [message], "change": "snooze",
                      "until": soon(&server, 60.0).await });
    let (status, _) = server.api(&sam, "POST", "/changes", Some(one)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let timeless = json!({ "in": "inbox", "conversations": [lunch["id"]], "change": "snooze" });
    let (status, _) = server.api(&sam, "POST", "/changes", Some(timeless)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    shows(&server, &sam, "inbox", &["News", "Lunch"]).await;

    // Snoozed: out of the Inbox, in Snoozed with its time, and still
    // among everything. Undoing it puts it back.
    let until = soon(&server, 3600.0).await;
    let undo = ok(
        &server,
        &sam,
        "POST",
        "/changes",
        Some(snooze("inbox", &lunch, &until)),
    )
    .await;
    shows(&server, &sam, "inbox", &["News"]).await;
    let snoozed = shows(&server, &sam, "snoozed", &["Lunch"]).await;
    assert_eq!(snoozed[0]["snoozed"], until.as_str());
    let open = ok(
        &server,
        &sam,
        "GET",
        &format!(
            "/conversations/{}?in=snoozed",
            lunch["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(open["snoozed"], until.as_str());
    assert_eq!(open["inbox"], false);
    let all = list(&server, &sam, "all").await;
    assert_eq!(subjects(&all), ["News", "Lunch"]);
    assert_eq!(all[1]["snoozed"], until.as_str());
    // Mail apps see it in a folder of its own.
    server.settle().await;
    assert_eq!(in_folder(&server, ".Snoozed").len(), 1);
    ok(&server, &sam, "POST", "/changes/undo", Some(undo)).await;
    shows(&server, &sam, "inbox", &["News", "Lunch"]).await;
    assert!(list(&server, &sam, "snoozed").await.is_empty());
    assert!(list(&server, &sam, "all").await[1].get("snoozed").is_none());

    // Snoozing again changes the time. It comes back above News, which
    // came after it, unread, and in the bell.
    let later = soon(&server, 3600.0).await;
    ok(
        &server,
        &sam,
        "POST",
        "/changes",
        Some(snooze("inbox", &lunch, &later)),
    )
    .await;
    let snoozed = shows(&server, &sam, "snoozed", &["Lunch"]).await;
    let until = soon(&server, 2.0).await;
    ok(
        &server,
        &sam,
        "POST",
        "/changes",
        Some(snooze("snoozed", &snoozed[0], &until)),
    )
    .await;
    assert_eq!(
        list(&server, &sam, "snoozed").await[0]["snoozed"],
        until.as_str()
    );
    let back = shows(&server, &sam, "inbox", &["Lunch", "News"]).await;
    assert_eq!(back[0]["unread"], true);
    assert!(back[0].get("snoozed").is_none());
    assert!(list(&server, &sam, "snoozed").await.is_empty());
    let bell = ok(&server, &sam, "GET", "/bell", None).await;
    assert!(
        bell.as_array()
            .unwrap()
            .iter()
            .any(|one| one["subject"] == "Lunch"),
        "{bell}"
    );
    server.settle().await;
    assert!(in_folder(&server, ".Snoozed").is_empty());
}

#[tokio::test]
async fn a_new_message_brings_a_snoozed_conversation_back() {
    let mut server = start().await;
    let sam = server.sign_in(server.sam).await;
    server
        .deliver(server.sam, &letter("Plans", "plans@x", None))
        .await;
    server.restart().await;
    let rows = shows(&server, &sam, "inbox", &["Plans"]).await;
    let until = soon(&server, 3600.0).await;
    ok(
        &server,
        &sam,
        "POST",
        "/changes",
        Some(snooze("inbox", &rows[0], &until)),
    )
    .await;
    shows(&server, &sam, "inbox", &[]).await;

    // Kim answers: the whole conversation is back.
    server
        .deliver(
            server.sam,
            &letter("Re: Plans", "plans2@x", Some("plans@x")),
        )
        .await;
    server.restart().await;
    let back = shows(&server, &sam, "inbox", &["Plans"]).await;
    assert_eq!(back[0]["messages"], 2);
    assert_eq!(back[0]["id"], rows[0]["id"]);
    assert!(list(&server, &sam, "snoozed").await.is_empty());

    // Archived from Snoozed, it's in Archive and stays there.
    let until = soon(&server, 2.0).await;
    ok(
        &server,
        &sam,
        "POST",
        "/changes",
        Some(snooze("inbox", &back[0], &until)),
    )
    .await;
    let snoozed = shows(&server, &sam, "snoozed", &["Plans"]).await;
    let archive = json!({ "in": "snoozed", "conversations": [snoozed[0]["id"]],
                          "change": "archive" });
    ok(&server, &sam, "POST", "/changes", Some(archive)).await;
    assert!(list(&server, &sam, "snoozed").await.is_empty());
    shows(&server, &sam, "archive", &["Plans"]).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(list(&server, &sam, "inbox").await.is_empty());
    shows(&server, &sam, "archive", &["Plans"]).await;

    // Snoozing from Archive brings it to the Inbox. Put in Trash and
    // taken out again, it's in the Inbox rather than snoozed.
    let archived = list(&server, &sam, "archive").await;
    let until = soon(&server, 3600.0).await;
    ok(
        &server,
        &sam,
        "POST",
        "/changes",
        Some(snooze("archive", &archived[0], &until)),
    )
    .await;
    assert!(list(&server, &sam, "archive").await.is_empty());
    let snoozed = shows(&server, &sam, "snoozed", &["Plans"]).await;
    let trash = json!({ "in": "snoozed", "conversations": [snoozed[0]["id"]], "change": "trash" });
    ok(&server, &sam, "POST", "/changes", Some(trash)).await;
    assert!(list(&server, &sam, "snoozed").await.is_empty());
    let trashed = shows(&server, &sam, "trash", &["Plans"]).await;
    let restore = json!({ "in": "trash", "conversations": [trashed[0]["id"]],
                          "change": "restore" });
    ok(&server, &sam, "POST", "/changes", Some(restore)).await;
    shows(&server, &sam, "inbox", &["Plans"]).await;
    assert!(list(&server, &sam, "snoozed").await.is_empty());

    // Moved to the Inbox from Snoozed, it's no longer snoozed.
    let inbox = list(&server, &sam, "inbox").await;
    ok(
        &server,
        &sam,
        "POST",
        "/changes",
        Some(snooze("inbox", &inbox[0], &until)),
    )
    .await;
    let snoozed = shows(&server, &sam, "snoozed", &["Plans"]).await;
    let unsnooze = json!({ "in": "snoozed", "conversations": [snoozed[0]["id"]],
                           "change": "inbox" });
    ok(&server, &sam, "POST", "/changes", Some(unsnooze)).await;
    shows(&server, &sam, "inbox", &["Plans"]).await;
    assert!(list(&server, &sam, "snoozed").await.is_empty());

    // One message of it moved to the Inbox brings the rest along.
    let inbox = list(&server, &sam, "inbox").await;
    ok(
        &server,
        &sam,
        "POST",
        "/changes",
        Some(snooze("inbox", &inbox[0], &until)),
    )
    .await;
    let snoozed = shows(&server, &sam, "snoozed", &["Plans"]).await;
    let path = format!(
        "/conversations/{}?in=snoozed",
        snoozed[0]["id"].as_str().unwrap()
    );
    let open = ok(&server, &sam, "GET", &path, None).await;
    let first =
        json!({ "in": "snoozed", "messages": [open["messages"][0]["id"]], "change": "inbox" });
    ok(&server, &sam, "POST", "/changes", Some(first)).await;
    let back = shows(&server, &sam, "inbox", &["Plans"]).await;
    assert_eq!(back[0]["messages"], 2);
    assert!(list(&server, &sam, "snoozed").await.is_empty());
}

#[tokio::test]
async fn a_conversation_of_only_your_own_comes_back_to_the_inbox() {
    let server = start().await;
    let sam = server.sign_in(server.sam).await;
    let draft = json!({
        "to": [{ "name": null, "address": "alex@home.example.com" }], "subject": "Quote",
        "html": "<div>How much?</div>", "text": "How much?",
    });
    let saved = ok(&server, &sam, "POST", "/drafts", Some(draft)).await;
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    ok(
        &server,
        &sam,
        "POST",
        &path,
        Some(json!({ "version": saved["version"] })),
    )
    .await;
    let sent = shows(&server, &sam, "sent", &["Quote"]).await;
    let until = soon(&server, 2.0).await;
    ok(
        &server,
        &sam,
        "POST",
        "/changes",
        Some(snooze("sent", &sent[0], &until)),
    )
    .await;
    // Still in Sent, and snoozed until it's in the Inbox.
    shows(&server, &sam, "snoozed", &["Quote"]).await;
    assert_eq!(subjects(&list(&server, &sam, "sent").await), ["Quote"]);
    shows(&server, &sam, "inbox", &["Quote"]).await;
    assert!(list(&server, &sam, "snoozed").await.is_empty());
    assert_eq!(subjects(&list(&server, &sam, "sent").await), ["Quote"]);
}
