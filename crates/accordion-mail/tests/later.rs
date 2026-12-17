//! Messages that wait before they go: undoing Send, sending at a time, and
//! signatures.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::{Server, start};
use serde_json::{Value, json};

const ALEX: &str = "alex@home.example.com";

fn draft(subject: &str) -> Value {
    json!({
        "to": [{ "name": null, "address": ALEX }], "subject": subject,
        "html": "<div>See you there</div>", "text": "See you there",
    })
}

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

/// The sidebar's count of a mailbox, or of Scheduled.
async fn counted(server: &Server, bearer: &str, role: &str) -> u64 {
    let found = ok(server, bearer, "GET", "/mailboxes", None).await;
    if role == "scheduled" {
        return found["scheduled"].as_u64().unwrap();
    }
    found["mailboxes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mailbox| mailbox["role"] == role)
        .unwrap()["count"]
        .as_u64()
        .unwrap()
}

/// Waits until `list` has a conversation called `subject`.
async fn arrives(server: &Server, bearer: &str, name: &str, subject: &str) -> Vec<Value> {
    for _ in 0..300 {
        let found = list(server, bearer, name).await;
        if subjects(&found).contains(&subject) {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{subject} never came to {name}");
}

async fn send(
    server: &Server,
    bearer: &str,
    saved: &Value,
    at: Option<&str>,
) -> (StatusCode, Value) {
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    let body = match at {
        Some(at) => json!({ "version": saved["version"], "at": at }),
        None => json!({ "version": saved["version"] }),
    };
    server.api(bearer, "POST", &path, Some(body)).await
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

#[tokio::test]
async fn sending_waits_while_it_can_be_undone() {
    let server = start().await;
    let sam = server.sign_in(server.sam).await;
    let alex = server.sign_in(server.alex).await;
    let (status, _) = server
        .api(
            &sam,
            "PUT",
            "/writing",
            Some(json!({ "undo_seconds": 7, "sign_answers": true })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    ok(
        &server,
        &sam,
        "PUT",
        "/writing",
        Some(json!({ "undo_seconds": 5, "sign_answers": true })),
    )
    .await;
    let writing = ok(&server, &sam, "GET", "/writing", None).await;
    assert_eq!(writing["undo_seconds"], 5);

    let saved = ok(&server, &sam, "POST", "/drafts", Some(draft("Picnic"))).await;
    let (status, sent) = send(&server, &sam, &saved, None).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    assert!(sent["send_at"].is_string(), "{sent}");
    assert_eq!(sent["conversation"], saved["conversation"]);
    // Nowhere while it can be undone, and not changed either.
    for name in ["drafts", "sent", "scheduled", "all"] {
        assert!(list(&server, &sam, name).await.is_empty(), "{name}");
    }
    assert_eq!(counted(&server, &sam, "drafts").await, 0);
    assert_eq!(counted(&server, &sam, "scheduled").await, 0);
    let path = format!(
        "/conversations/{}?in=all",
        saved["conversation"].as_str().unwrap()
    );
    let (status, _) = server.api(&sam, "GET", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let id = saved["id"].as_str().unwrap();
    let mut change = draft("Picnic at noon");
    change["version"] = saved["version"].clone();
    let (status, _) = server
        .api(&sam, "PUT", &format!("/drafts/{id}"), Some(change))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = send(&server, &sam, &saved, None).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Undone, it's a draft again, as it was.
    let back = ok(&server, &sam, "POST", &format!("/drafts/{id}/cancel"), None).await;
    assert_eq!(back["subject"], "Picnic");
    assert_eq!(back["version"], saved["version"].as_i64().unwrap() + 1);
    assert_eq!(subjects(&list(&server, &sam, "drafts").await), ["Picnic"]);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(list(&server, &alex, "inbox").await.is_empty());

    // Sent again, it goes once the time to undo it is up.
    let (status, sent) = send(&server, &sam, &back, None).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(list(&server, &alex, "inbox").await.is_empty());
    arrives(&server, &alex, "inbox", "Picnic").await;
    let rows = arrives(&server, &sam, "sent", "Picnic").await;
    assert_eq!(rows[0]["id"], saved["conversation"]);
    assert!(list(&server, &sam, "drafts").await.is_empty());
    let (status, gone) = server
        .api(&sam, "POST", &format!("/drafts/{id}/cancel"), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{gone}");
    assert_eq!(gone["error"], "It's sent already.");
}

#[tokio::test]
async fn a_message_goes_at_the_time_chosen() {
    let server = start().await;
    let sam = server.sign_in(server.sam).await;
    let alex = server.sign_in(server.alex).await;
    let saved = ok(&server, &sam, "POST", "/drafts", Some(draft("Picnic"))).await;
    for wrong in [
        "yesterday",
        "2020-01-01T08:00:00.000Z",
        "2099-01-01T08:00:00.000Z",
    ] {
        let (status, answer) = send(&server, &sam, &saved, Some(wrong)).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{wrong}: {answer}"
        );
    }

    // Scheduled, it shows in Scheduled with its time, and not in Drafts.
    let at = soon(&server, 3600.0).await;
    let (status, sent) = send(&server, &sam, &saved, Some(&at)).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    assert_eq!(sent["send_at"], at);
    let rows = list(&server, &sam, "scheduled").await;
    assert_eq!(subjects(&rows), ["Picnic"]);
    assert_eq!(rows[0]["at"], at);
    assert_eq!(rows[0]["scheduled"], at);
    assert_eq!(rows[0]["to"], json!([ALEX]));
    // It opens as a conversation, not in a window to write in.
    assert!(rows[0]["draft_id"].is_null());
    assert!(list(&server, &sam, "drafts").await.is_empty());
    assert_eq!(counted(&server, &sam, "scheduled").await, 1);
    assert_eq!(counted(&server, &sam, "drafts").await, 0);
    let path = format!(
        "/conversations/{}?in=scheduled",
        rows[0]["id"].as_str().unwrap()
    );
    let opened = ok(&server, &sam, "GET", &path, None).await;
    assert_eq!(opened["messages"][0]["send_at"], at);
    // It doesn't go sooner by being sent again.
    let (status, _) = send(&server, &sam, &saved, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(list(&server, &alex, "inbox").await.is_empty());

    // Canceled, then scheduled for a moment from now, it goes then.
    let id = saved["id"].as_str().unwrap();
    let back = ok(&server, &sam, "POST", &format!("/drafts/{id}/cancel"), None).await;
    assert!(list(&server, &sam, "scheduled").await.is_empty());
    let at = soon(&server, 2.0).await;
    let (status, _) = send(&server, &sam, &back, Some(&at)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(counted(&server, &sam, "scheduled").await, 1);
    arrives(&server, &alex, "inbox", "Picnic").await;
    arrives(&server, &sam, "sent", "Picnic").await;
    assert_eq!(counted(&server, &sam, "scheduled").await, 0);

    // One that goes to Trash doesn't go, even once it's back.
    let saved = ok(&server, &sam, "POST", "/drafts", Some(draft("Barbecue"))).await;
    let at = soon(&server, 2.0).await;
    let (status, _) = send(&server, &sam, &saved, Some(&at)).await;
    assert_eq!(status, StatusCode::OK);
    let trash = json!({ "in": "scheduled", "messages": [saved["id"]], "change": "trash" });
    ok(&server, &sam, "POST", "/changes", Some(trash)).await;
    assert_eq!(counted(&server, &sam, "scheduled").await, 0);
    let restore = json!({ "in": "trash", "messages": [saved["id"]], "change": "restore" });
    ok(&server, &sam, "POST", "/changes", Some(restore)).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(subjects(&list(&server, &alex, "inbox").await), ["Picnic"]);
    assert_eq!(subjects(&list(&server, &sam, "drafts").await), ["Barbecue"]);

    // From Scheduled, a conversation is its waiting message alone.
    let theirs = server
        .deliver(
            server.sam,
            "From: Alex <alex@home.example.com>\r\nSubject: Lunch\r\nMessage-ID: <lunch@x>\r\n\r\n\
             Noon?",
        )
        .await;
    let mut answer = draft("Re: Lunch");
    answer["answers"] = json!({ "message": theirs, "how": "reply", "intro": "", "quote": false });
    let saved = ok(&server, &sam, "POST", "/drafts", Some(answer)).await;
    let at = soon(&server, 3600.0).await;
    let (status, _) = send(&server, &sam, &saved, Some(&at)).await;
    assert_eq!(status, StatusCode::OK);
    let rows = list(&server, &sam, "scheduled").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["messages"], 2);
    let trash = json!({ "in": "scheduled", "conversations": [rows[0]["id"]], "change": "trash" });
    ok(&server, &sam, "POST", "/changes", Some(trash)).await;
    assert!(list(&server, &sam, "scheduled").await.is_empty());
    let inbox = list(&server, &sam, "inbox").await;
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0]["id"], rows[0]["id"]);
}

#[tokio::test]
async fn a_message_that_cant_go_when_its_due_is_a_draft_again() {
    let server = start().await;
    let sam = server.sign_in(server.sam).await;
    let theirs = server
        .deliver(
            server.sam,
            "From: Alex <alex@home.example.com>\r\nSubject: Plans\r\nMessage-ID: <plans@x>\r\n\r\n\
             Saturday?",
        )
        .await;
    let mut answer = draft("Re: Plans");
    answer["answers"] =
        json!({ "message": theirs, "how": "reply", "intro": "Alex wrote:", "quote": true });
    let saved = ok(&server, &sam, "POST", "/drafts", Some(answer)).await;
    let at = soon(&server, 2.0).await;
    let (status, _) = send(&server, &sam, &saved, Some(&at)).await;
    assert_eq!(status, StatusCode::OK);
    // The message it quotes goes for good meanwhile.
    let trash = json!({ "in": "inbox", "messages": [theirs], "change": "trash" });
    ok(&server, &sam, "POST", "/changes", Some(trash)).await;
    ok(&server, &sam, "DELETE", "/trash", None).await;

    let rows = arrives(&server, &sam, "inbox", "Your message wasn't sent").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        subjects(&list(&server, &sam, "drafts").await),
        ["Re: Plans"]
    );
    assert_eq!(counted(&server, &sam, "scheduled").await, 0);
    let id = saved["id"].as_str().unwrap();
    let again = ok(&server, &sam, "GET", &format!("/drafts/{id}"), None).await;
    let problem = again["problem"].as_str().unwrap();
    assert!(problem.contains("was deleted"), "{problem}");
    assert!(list(&server, &sam, "sent").await.is_empty());
    // Changing it clears why.
    let mut change = draft("Re: Plans");
    change["version"] = again["version"].clone();
    ok(&server, &sam, "PUT", &format!("/drafts/{id}"), Some(change)).await;
    let again = ok(&server, &sam, "GET", &format!("/drafts/{id}"), None).await;
    assert!(again["problem"].is_null());
}

#[tokio::test]
async fn signatures_go_under_the_text_and_over_the_quote() {
    let server = start().await;
    let sam = server.sign_in(server.sam).await;
    let alex = server.sign_in(server.alex).await;
    let signature = json!({ "text": "\n  Sam Rivera  \nSkybro & Sons\n\n" });
    ok(&server, &sam, "PUT", "/writing/signature", Some(signature)).await;
    let elsewhere = json!({ "address": "sam@example.org", "text": "Sam" });
    let (status, _) = server
        .api(&sam, "PUT", "/writing/signature", Some(elsewhere))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let writing = ok(&server, &sam, "GET", "/writing", None).await;
    assert_eq!(
        writing["signatures"],
        json!({ "": "  Sam Rivera\nSkybro & Sons" })
    );

    for (subject, sign) in [("Signed", true), ("Plain", false)] {
        let mut signed = draft(subject);
        signed["sign"] = json!(sign);
        let saved = ok(&server, &sam, "POST", "/drafts", Some(signed)).await;
        ok(
            &server,
            &sam,
            "POST",
            &format!("/drafts/{}/send", saved["id"].as_str().unwrap()),
            Some(json!({ "version": saved["version"] })),
        )
        .await;
        let rows = arrives(&server, &alex, "inbox", subject).await;
        let row = rows.iter().find(|row| row["subject"] == subject).unwrap();
        let path = format!("/conversations/{}?in=inbox", row["id"].as_str().unwrap());
        let opened = ok(&server, &alex, "GET", &path, None).await;
        let message = &opened["messages"][0]["id"];
        let path = format!("/messages/{}/original", message.as_str().unwrap());
        let (_, _, bytes) = server.send(Some(&alex), "GET", &path, None).await;
        let whole = String::from_utf8(bytes).unwrap();
        assert_eq!(whole.contains("Skybro &amp; Sons"), sign, "{whole}");
        assert_eq!(
            whole.contains("See you there\r\n\r\n  Sam Rivera\r\nSkybro & Sons"),
            sign,
            "{whole}"
        );
    }

    // An answer has it between its text and what it quotes.
    let theirs = list(&server, &sam, "sent").await;
    let signed = theirs
        .iter()
        .find(|row| row["subject"] == "Signed")
        .unwrap();
    let path = format!("/conversations/{}?in=sent", signed["id"].as_str().unwrap());
    let opened = ok(&server, &sam, "GET", &path, None).await;
    let mut answer = draft("Re: Signed");
    answer["sign"] = json!(true);
    answer["answers"] = json!({
        "message": opened["messages"][0]["id"], "how": "reply", "intro": "Sam wrote:", "quote": true
    });
    let saved = ok(&server, &sam, "POST", "/drafts", Some(answer)).await;
    ok(
        &server,
        &sam,
        "POST",
        &format!("/drafts/{}/send", saved["id"].as_str().unwrap()),
        Some(json!({ "version": saved["version"] })),
    )
    .await;
    // It joins the conversation it answers.
    let rows = list(&server, &alex, "inbox").await;
    let row = rows.iter().find(|row| row["subject"] == "Signed").unwrap();
    let path = format!("/conversations/{}?in=inbox", row["id"].as_str().unwrap());
    let mut opened = Value::Null;
    for _ in 0..200 {
        opened = ok(&server, &alex, "GET", &path, None).await;
        if opened["messages"].as_array().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let message = &opened["messages"][1]["id"];
    let path = format!("/messages/{}/original", message.as_str().unwrap());
    let (_, _, bytes) = server.send(Some(&alex), "GET", &path, None).await;
    let whole = String::from_utf8(bytes).unwrap();
    let signed = whole.find("Skybro & Sons").expect("signed");
    let quoted = whole.find("Sam wrote:").expect("quoted");
    assert!(signed < quoted, "{whole}");
}
