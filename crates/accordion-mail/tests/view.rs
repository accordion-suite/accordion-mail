//! How each person's Mail looks: the settings, and lists with each message
//! on its own row.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::{Server, start};
use serde_json::{Value, json};

async fn ok(server: &Server, bearer: &str, method: &str, path: &str, body: Option<Value>) -> Value {
    let (status, answer) = server.api(bearer, method, path, body).await;
    assert!(status.is_success(), "{method} {path}: {status} {answer}");
    answer
}

async fn sent(server: &Server, bearer: &str, to: &str, subject: &str, answers: Option<Value>) {
    let draft = json!({
        "to": [{ "name": null, "address": to }],
        "subject": subject,
        "html": "<div>Hello</div>",
        "text": "Hello",
        "answers": answers,
    });
    let saved = ok(server, bearer, "POST", "/drafts", Some(draft)).await;
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    let version = json!({ "version": saved["version"] });
    ok(server, bearer, "POST", &path, Some(version)).await;
}

/// A list, once Mail has nothing left to do, and whether its rows are
/// single messages.
async fn list(server: &Server, bearer: &str, query: &str) -> (Vec<Value>, bool) {
    server.settle().await;
    let answer = ok(
        server,
        bearer,
        "GET",
        &format!("/conversations?{query}"),
        None,
    )
    .await;
    (
        answer["conversations"].as_array().unwrap().clone(),
        answer["single"].as_bool().unwrap(),
    )
}

#[tokio::test]
async fn each_message_can_have_a_row_of_its_own() {
    let server = start().await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;

    let view = ok(&server, &sam, "GET", "/view", None).await;
    assert_eq!(
        view,
        json!({ "single": false, "pane": "off", "writing": "window" })
    );
    let chosen = json!({ "single": true, "pane": "right", "writing": "full" });
    ok(&server, &sam, "PUT", "/view", Some(chosen.clone())).await;
    assert_eq!(ok(&server, &sam, "GET", "/view", None).await, chosen);
    // Changed again, every part follows.
    let again = json!({ "single": false, "pane": "below", "writing": "window" });
    ok(&server, &sam, "PUT", "/view", Some(again.clone())).await;
    assert_eq!(ok(&server, &sam, "GET", "/view", None).await, again);
    ok(&server, &sam, "PUT", "/view", Some(chosen.clone())).await;
    // Each person's own.
    assert_eq!(
        ok(&server, &alex, "GET", "/view", None).await["pane"],
        "off"
    );
    let sideways = json!({ "single": true, "pane": "sideways", "writing": "full" });
    assert_eq!(
        server.api(&sam, "PUT", "/view", Some(sideways)).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Two messages in one conversation.
    let to = ok(&server, &sam, "GET", "/aliases", None).await["address"]
        .as_str()
        .unwrap()
        .to_owned();
    sent(&server, &alex, &to, "Plans", None).await;
    let (rows, _) = list(&server, &alex, "in=sent").await;
    let path = format!("/conversations/{}?in=sent", rows[0]["id"].as_str().unwrap());
    let first = ok(&server, &alex, "GET", &path, None).await["messages"][0]["id"].clone();
    let answers = json!({ "message": first, "how": "reply", "intro": "", "quote": false });
    sent(&server, &alex, &to, "Re: Plans", Some(answers)).await;
    let mut grouped = Vec::new();
    for _ in 0..100 {
        (grouped, _) = list(&server, &sam, "in=inbox").await;
        if grouped.len() == 1 && grouped[0]["messages"] == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(grouped.len(), 1);
    assert_eq!(grouped[0]["messages"], 2);
    let thread = grouped[0]["id"].clone();

    let (rows, single) = list(&server, &sam, "in=inbox&single=true").await;
    assert!(single);
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row["thread"] == thread));
    assert!(rows.iter().all(|row| row["messages"] == 1));
    assert_ne!(rows[0]["id"], rows[1]["id"]);
    assert!(rows.iter().all(|row| row["id"] != thread));
    assert_eq!(rows[0]["subject"], "Re: Plans");
    // Narrowed by a filter, it's conversations still.
    let (narrowed, single) = list(&server, &sam, "in=inbox&single=true&unread=true").await;
    assert!(!single);
    assert_eq!(narrowed.len(), 1);

    // A message opens on its own.
    let path = format!(
        "/conversations/{}?in=inbox&single=true",
        rows[1]["id"].as_str().unwrap()
    );
    let opened = ok(&server, &sam, "GET", &path, None).await;
    assert_eq!(opened["id"], thread);
    assert_eq!(opened["messages"].as_array().unwrap().len(), 1);
    assert_eq!(opened["messages"][0]["id"], rows[1]["id"]);
    let path = format!(
        "/conversations/{}?in=inbox&single=true",
        thread.as_str().unwrap()
    );
    assert_eq!(
        server.api(&sam, "GET", &path, None).await.0,
        StatusCode::NOT_FOUND
    );

    // And changes alone.
    let archive = json!({ "in": "inbox", "messages": [rows[1]["id"]], "change": "archive" });
    ok(&server, &sam, "POST", "/changes", Some(archive)).await;
    let (rows, _) = list(&server, &sam, "in=inbox&single=true").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["subject"], "Re: Plans");
    // In Archive, it's a row of its own there too.
    let (archived, _) = list(&server, &sam, "in=archive&single=true").await;
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0]["subject"], "Plans");
}
