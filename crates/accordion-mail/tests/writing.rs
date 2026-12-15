//! Writing messages, sending them, and how they reach people.

mod common;

use accordion_types::{Role, UserId};
use axum::http::StatusCode;
use common::{Server, files, person, start};
use serde_json::{Value, json};

const SAM: &str = "sam@home.example.com";
const ALEX: &str = "alex@home.example.com";

fn to(addresses: &[&str]) -> Value {
    addresses
        .iter()
        .map(|address| json!({ "name": null, "address": address }))
        .collect()
}

fn words(to: Value, subject: &str, text: &str) -> Value {
    json!({ "to": to, "subject": subject, "html": format!("<div>{text}</div>"), "text": text })
}

/// Writes and sends a message, and returns the answer to sending it.
async fn send(server: &Server, bearer: &str, draft: Value) -> (StatusCode, Value) {
    let (status, saved) = server.api(bearer, "POST", "/drafts", Some(draft)).await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    send_draft(server, bearer, &saved).await
}

async fn send_draft(server: &Server, bearer: &str, draft: &Value) -> (StatusCode, Value) {
    let path = format!("/drafts/{}/send", draft["id"].as_str().unwrap());
    let version = json!({ "version": draft["version"] });
    server.api(bearer, "POST", &path, Some(version)).await
}

async fn list(server: &Server, bearer: &str, list: &str) -> Vec<Value> {
    let (status, found) = server
        .api(bearer, "GET", &format!("/conversations?in={list}"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    found["conversations"].as_array().unwrap().clone()
}

async fn open(server: &Server, bearer: &str, list: &str, id: &Value) -> Value {
    let path = format!("/conversations/{}?in={list}", id.as_str().unwrap());
    let (status, found) = server.api(bearer, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{found}");
    found
}

/// The whole message, as whoever signed in has it.
async fn original(server: &Server, bearer: &str, id: &Value) -> String {
    let path = format!("/messages/{}/original", id.as_str().unwrap());
    let (status, _, bytes) = server.send(Some(bearer), "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    String::from_utf8(bytes).unwrap()
}

/// Waits until `list` has `count` conversations, and returns them.
async fn arrived(server: &Server, bearer: &str, name: &str, count: usize) -> Vec<Value> {
    for _ in 0..200 {
        let found = list(server, bearer, name).await;
        if found.len() == count {
            return found;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!(
        "{name} never had {count}: {:?}",
        list(server, bearer, name).await
    );
}

async fn count(server: &Server, sql: &'static str) -> i64 {
    server
        .services
        .db
        .read(move |conn| conn.query_row(sql, [], |row| row.get(0)))
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap()
}

/// Makes everything in the queue due, as though `days` had gone by.
async fn later(server: &Server, days: u32) {
    server
        .services
        .db
        .write(move |tx| {
            tx.execute(
                "UPDATE mail_deliveries SET next_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 second'),
                     queued_at = strftime('%Y-%m-%dT%H:%M:%fZ', queued_at, ?1)",
                [format!("-{days} days")],
            )
        })
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap();
}

async fn limit(server: &Server, owner: UserId, bytes: Option<u64>) {
    server
        .services
        .storage
        .set_quota(owner, bytes)
        .await
        .unwrap();
}

#[tokio::test]
async fn drafts_are_saved_as_they_are_written() {
    let server = start().await;
    let alex = server.sign_in(server.alex).await;
    let (status, draft) = server
        .api(
            &alex,
            "POST",
            "/drafts",
            Some(words(to(&["sa"]), " Walk\r\nBcc: x ", "Shall")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    assert_eq!(draft["version"], 1);
    // A line break can't start another header.
    assert_eq!(draft["subject"], "Walk Bcc: x");
    let id = draft["id"].as_str().unwrap().to_owned();
    let path = format!("/drafts/{id}");

    let rows = list(&server, &alex, "drafts").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["draft_id"], draft["id"]);
    assert_eq!(rows[0]["preview"], "Shall");
    assert_eq!(rows[0]["to"], json!(["sa"]));
    assert_eq!(rows[0]["unread"], false);

    let mut next = words(to(&[SAM]), "Walk", "Shall we walk?");
    next["version"] = json!(1);
    let (status, saved) = server.api(&alex, "PUT", &path, Some(next.clone())).await;
    assert_eq!((status, &saved), (StatusCode::OK, &json!({ "version": 2 })));
    // Another window still has the first version.
    let (status, _) = server.api(&alex, "PUT", &path, Some(next.clone())).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (_, found) = server.api(&alex, "GET", &path, None).await;
    assert_eq!(found["version"], 2);
    assert_eq!(found["text"], "Shall we walk?");
    assert_eq!(
        list(&server, &alex, "drafts").await[0]["preview"],
        "Shall we walk?"
    );
    // Only the newest text is kept, and the Maildir has it.
    let refs = "SELECT count(*) FROM storage_blob_refs WHERE module = 'mail'";
    assert_eq!(count(&server, refs).await, 1);
    server.settle().await;
    let on_disk = files(&server.maildir("alex"));
    assert_eq!(on_disk.len(), 1, "{on_disk:?}");
    assert!(on_disk[0].starts_with(".Drafts/cur/") && on_disk[0].ends_with(":2,DS"));
    let text = std::fs::read_to_string(server.maildir("alex").join(&on_disk[0])).unwrap();
    assert!(text.contains("Shall we walk?") && text.contains("To: <sam@home.example.com>"));
    // Mail apps see each save as a new message.
    assert_eq!(count(&server, "SELECT uid FROM mail_placements").await, 2);

    // In Trash, it waits to be restored.
    let trash = json!({ "in": "drafts", "messages": [id], "change": "trash" });
    let (_, undo) = server.api(&alex, "POST", "/changes", Some(trash)).await;
    next["version"] = json!(2);
    let (status, _) = server.api(&alex, "PUT", &path, Some(next)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    server.api(&alex, "POST", "/changes/undo", Some(undo)).await;

    let (status, _) = server.api(&alex, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(list(&server, &alex, "drafts").await.len(), 0);
    assert_eq!(count(&server, refs).await, 0);
}

#[tokio::test]
async fn a_message_reaches_everyone_once_and_its_answer_joins_it() {
    let server = start().await;
    let kim = person(&server.services.identity, "kim", Role::User).await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;
    let kim = server.sign_in(kim).await;

    let mut draft = words(to(&[SAM, "SAM@Home.example.com"]), "Walk", "Shall we?");
    draft["bcc"] = to(&["kim@home.example.com"]);
    let (status, saved) = server.api(&alex, "POST", "/drafts", Some(draft)).await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let (status, sent) = send_draft(&server, &alex, &saved).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    // A second press of Send finds nothing to send.
    let (status, _) = send_draft(&server, &alex, &saved).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let at_sam = arrived(&server, &sam, "inbox", 1).await;
    assert_eq!(at_sam[0]["subject"], "Walk");
    assert_eq!(at_sam[0]["unread"], true);
    assert_eq!(at_sam[0]["people"][0]["name"], "alex");
    assert_eq!(arrived(&server, &kim, "inbox", 1).await.len(), 1);
    assert_eq!(list(&server, &alex, "inbox").await.len(), 0);
    assert_eq!(list(&server, &alex, "drafts").await.len(), 0);

    // Only the sender's copy says who got it without the others knowing.
    let opened = open(&server, &sam, "inbox", &at_sam[0]["id"]).await;
    let message = &opened["messages"][0];
    assert_eq!(message["to"][0]["name"], "sam");
    assert_eq!(message["bcc"], json!([]));
    assert!(
        !original(&server, &sam, &message["id"])
            .await
            .contains("kim")
    );
    let mine = open(&server, &alex, "sent", &sent["conversation"]).await;
    assert_eq!(
        mine["messages"][0]["bcc"][0]["address"],
        "kim@home.example.com"
    );
    assert_eq!(mine["messages"][0]["undelivered"], json!([]));

    let mut answer = words(to(&[ALEX]), "Re: Walk", "Yes!");
    answer["answers"] = json!({
        "message": message["id"], "how": "reply", "intro": "On Monday, alex <a@b> wrote:",
        "quote": true
    });
    let (status, answered) = server.api(&sam, "POST", "/drafts", Some(answer)).await;
    assert_eq!(status, StatusCode::CREATED, "{answered}");
    // While it's a draft, it's in the conversation already.
    assert_eq!(answered["conversation"], at_sam[0]["id"]);
    let (status, _) = send_draft(&server, &sam, &answered).await;
    assert_eq!(status, StatusCode::OK);

    let at_alex = arrived(&server, &alex, "inbox", 1).await;
    assert_eq!(at_alex[0]["id"], sent["conversation"]);
    assert_eq!(at_alex[0]["messages"], 2);
    assert_eq!(at_alex[0]["preview"], "Yes!");
    let both = open(&server, &sam, "inbox", &at_sam[0]["id"]).await;
    assert_eq!(both["messages"].as_array().unwrap().len(), 2);
    let text = original(&server, &sam, &both["messages"][1]["id"]).await;
    assert!(text.contains("> Shall we?"), "{text}");
    assert!(text.contains("On Monday, alex <a@b> wrote:"));
    let flagged = "SELECT count(*) FROM mail_messages WHERE answered = 1";
    assert_eq!(count(&server, flagged).await, 1);
    assert_eq!(
        count(&server, "SELECT count(*) FROM mail_deliveries").await,
        0
    );
    // Nothing of the drafts is left behind.
    assert_eq!(
        count(
            &server,
            "SELECT count(*) FROM storage_blob_refs WHERE module = 'mail'"
        )
        .await,
        count(&server, "SELECT count(*) FROM mail_messages").await
    );

    // Under another subject, it's another conversation.
    let mut other = words(to(&[ALEX]), "Dinner", "And after?");
    other["answers"] = json!({
        "message": message["id"], "how": "reply", "intro": "", "quote": false
    });
    send(&server, &sam, other).await;
    arrived(&server, &alex, "inbox", 2).await;
}

#[tokio::test]
async fn a_message_to_yourself_is_one_message() {
    let server = start().await;
    let alex = server.sign_in(server.alex).await;
    let (status, sent) = send(&server, &alex, words(to(&[ALEX, SAM]), "Note", "Milk")).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    let inbox = list(&server, &alex, "inbox").await;
    assert_eq!(inbox[0]["id"], sent["conversation"]);
    assert_eq!(inbox[0]["messages"], 1);
    assert_eq!(inbox[0]["unread"], true);
    assert_eq!(list(&server, &alex, "sent").await.len(), 1);
    let sam = server.sign_in(server.sam).await;
    arrived(&server, &sam, "inbox", 1).await;
}

#[tokio::test]
async fn files_go_with_a_message_and_a_forward_takes_them_on() {
    let server = start().await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;
    let (_, draft) = server
        .api(
            &alex,
            "POST",
            "/drafts",
            Some(words(to(&[SAM]), "Plans", "x")),
        )
        .await;
    let id = draft["id"].as_str().unwrap();
    let path = format!("/drafts/{id}");
    let add = |name: &str, kind: &'static str, contents: &'static [u8], inline: bool| {
        let inline = if inline { "&inline=1" } else { "" };
        let path = format!("{path}/files?name={name}{inline}");
        let (server, alex) = (&server, &alex);
        async move { server.upload(alex, &path, kind, contents).await }
    };
    let (status, notes) = add("a%2Fnotes.txt", "text/plain", b"one\ntwo\r\n", false).await;
    assert_eq!(status, StatusCode::CREATED, "{notes}");
    assert_eq!(notes["name"], "a_notes.txt");
    let (_, dropped) = add("no.txt", "text/plain", b"no", false).await;
    let (_, picture) = add("map.png", "image/png", b"\x89PNG map", true).await;
    let (_, unused) = add("old.png", "image/png", b"\x89PNG old", true).await;
    assert_eq!(unused["number"], 4);
    let (status, _) = add("page.html", "text/html", b"<p>", true).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let gone = format!("{path}/files/{}", dropped["number"]);
    let (status, _) = server.api(&alex, "DELETE", &gone, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // One from Drive, which has to be theirs to open.
    let storage = &server.services.storage;
    let top = storage.top_folder(server.alex).await.unwrap();
    let item = storage
        .create_file(top, "Trip.pdf", &b"%PDF"[..])
        .await
        .unwrap();
    let theirs = storage.top_folder(server.sam).await.unwrap();
    let theirs = storage
        .create_file(theirs, "Private.pdf", &b"%PDF"[..])
        .await
        .unwrap();
    let drive = format!("{path}/files/drive");
    let (status, _) = server
        .api(&alex, "POST", &drive, Some(json!({ "items": [theirs.id] })))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, from_drive) = server
        .api(&alex, "POST", &drive, Some(json!({ "items": [item.id] })))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{from_drive}");
    assert_eq!(from_drive[0]["content_type"], "application/pdf");

    // The draft shows its files before it's sent.
    let part = format!("/messages/{id}/parts/{}?show=1", picture["number"]);
    let (status, _, bytes) = server.send(Some(&alex), "GET", &part, None).await;
    assert_eq!((status, &bytes[..]), (StatusCode::OK, &b"\x89PNG map"[..]));
    assert_eq!(list(&server, &alex, "drafts").await[0]["attachments"], true);

    // All of it has to fit in a message.
    let size = |bytes: i64| {
        server.services.db.write(move |tx| {
            tx.execute(
                "UPDATE mail_draft_files SET size = ?1 WHERE number = 1",
                [bytes],
            )
        })
    };
    size(40 * 1024 * 1024)
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap();
    let (status, _) = add("more.txt", "text/plain", b"more", false).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    size(9)
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap();

    let content_id = picture["content_id"].as_str().unwrap();
    let save = json!({
        "version": 1, "to": to(&[SAM]), "subject": "Plans", "text": "Look: [map.png]",
        "html": format!("<div>Look: <img src=\"cid:{content_id}\"></div>")
    });
    let (_, saved) = server.api(&alex, "PUT", &path, Some(save)).await;
    let (status, _) = send_draft(
        &server,
        &alex,
        &json!({ "id": id, "version": saved["version"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let inbox = arrived(&server, &sam, "inbox", 1).await;
    let message = open(&server, &sam, "inbox", &inbox[0]["id"]).await["messages"][0].clone();
    let names = |message: &Value| -> Vec<String> {
        let files = message["attachments"].as_array().unwrap();
        files
            .iter()
            .map(|file| file["name"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(names(&message), ["a_notes.txt", "Trip.pdf"]);
    let body = original(&server, &sam, &message["id"]).await;
    assert!(!body.contains("old.png") && !body.contains("no.txt"));
    let page = format!("/messages/{}/page", message["id"].as_str().unwrap());
    let (status, _, page) = server.send(Some(&sam), "GET", &page, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&page).contains("<img src=\"parts/"));

    // Sam passes it on to themselves.
    let mut forward = words(to(&[SAM]), "Fwd: Plans", "");
    forward["answers"] = json!({
        "message": message["id"], "how": "forward", "quote": true,
        "intro": "---------- Forwarded message ---------\nFrom: alex"
    });
    let (status, forward) = server.api(&sam, "POST", "/drafts", Some(forward)).await;
    assert_eq!(status, StatusCode::CREATED, "{forward}");
    assert_eq!(forward["files"].as_array().unwrap().len(), 2);
    let (status, sent) = send_draft(&server, &sam, &forward).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    let opened = open(&server, &sam, "sent", &sent["conversation"]).await;
    let passed_on = opened["messages"].as_array().unwrap().last().unwrap();
    assert_eq!(names(passed_on), ["a_notes.txt", "Trip.pdf"]);
    let id = passed_on["id"].as_str().unwrap();
    let file = format!(
        "/messages/{id}/parts/{}",
        passed_on["attachments"][0]["part"]
    );
    let (_, _, bytes) = server.send(Some(&sam), "GET", &file, None).await;
    assert_eq!(&bytes[..], b"one\ntwo\r\n");
    let (_, _, page) = server
        .send(Some(&sam), "GET", &format!("/messages/{id}/page"), None)
        .await;
    let page = String::from_utf8_lossy(&page);
    assert!(page.contains("<img src=\"parts/"), "{page}");
    // A forwarded message isn't folded away.
    assert!(
        !page.contains("<details>") && page.contains("From: alex"),
        "{page}"
    );
    let left = "SELECT count(*) FROM mail_draft_files";
    assert_eq!(count(&server, left).await, 0);
    let refs = "SELECT count(*) FROM storage_blob_refs WHERE module = 'mail'";
    let messages = "SELECT count(*) FROM mail_messages";
    assert_eq!(count(&server, refs).await, count(&server, messages).await);
}

#[tokio::test]
async fn refuses_addresses_mail_cant_go_to() {
    let server = start().await;
    let alex = server.sign_in(server.alex).await;
    for (address, says) in [
        ("lee@example.org", "isn't on this server"),
        ("lee@home.example.com", "Nobody here"),
        ("sam", "isn't an email address"),
    ] {
        let (status, answer) = send(&server, &alex, words(to(&[SAM, address]), "Hi", "Hi")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let answer = answer["error"].as_str().unwrap();
        assert!(
            answer.contains(says) && answer.contains(address),
            "{answer}"
        );
    }
    let (status, _) = send(&server, &alex, words(json!([]), "Hi", "Hi")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Nothing went, and the drafts are still there.
    assert_eq!(
        count(&server, "SELECT count(*) FROM mail_deliveries").await,
        0
    );
    assert_eq!(list(&server, &alex, "drafts").await.len(), 4);
    assert_eq!(list(&server, &alex, "sent").await.len(), 0);

    // A name the server had before still works.
    server
        .services
        .db
        .write(|tx| {
            tx.execute(
                "INSERT INTO mail_hosts VALUES ('old.example.com', '2026')",
                [],
            )
        })
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap();
    let (status, _) = send(
        &server,
        &alex,
        words(to(&["sam@old.example.com"]), "Hi", "Hi"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sam = server.sign_in(server.sam).await;
    arrived(&server, &sam, "inbox", 1).await;

    // An account that's turned off takes none.
    server
        .services
        .identity
        .turn_off_member(server.sam)
        .await
        .unwrap();
    let (status, _) = send(&server, &alex, words(to(&[SAM]), "Hi", "Hi")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn mail_to_someone_whose_storage_is_full_waits_for_room() {
    let mut server = start().await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;
    list(&server, &sam, "inbox").await;
    limit(&server, server.sam, Some(1)).await;
    let (status, sent) = send(&server, &alex, words(to(&[SAM]), "Walk", "Shall we?")).await;
    assert_eq!(status, StatusCode::OK);
    let waiting = |opened: &Value| opened["messages"][0]["undelivered"].clone();
    for _ in 0..200 {
        let opened = open(&server, &alex, "sent", &sent["conversation"]).await;
        if waiting(&opened) != json!([]) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let opened = open(&server, &alex, "sent", &sent["conversation"]).await;
    assert_eq!(waiting(&opened)[0]["name"], "sam");
    assert_eq!(waiting(&opened)[0]["why"], "full");

    // It's still waiting after a restart, and arrives once there's room.
    server.stop_mail().await;
    limit(&server, server.sam, None).await;
    later(&server, 0).await;
    server.start_mail().await;
    arrived(&server, &sam, "inbox", 1).await;
    let opened = open(&server, &alex, "sent", &sent["conversation"]).await;
    assert_eq!(waiting(&opened), json!([]));

    // After three days, the sender hears it didn't arrive.
    limit(&server, server.sam, Some(1)).await;
    let (_, sent) = send(&server, &alex, words(to(&[SAM]), "Dinner", "Tonight?")).await;
    for _ in 0..200 {
        if count(
            &server,
            "SELECT coalesce(max(tries), 0) FROM mail_deliveries",
        )
        .await
            > 0
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    later(&server, 4).await;
    server.restart().await;
    let told = arrived(&server, &alex, "inbox", 1).await;
    server.settle().await;
    let opened = open(&server, &alex, "inbox", &sent["conversation"]).await;
    let last = opened["messages"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(last["from"]["name"], "Accordion Mail");
    let text = last["preview"].as_str().unwrap();
    assert!(
        text.contains("sam (sam@home.example.com) wasn't delivered"),
        "{text}"
    );
    assert_eq!(told.len(), 1);
    assert_eq!(
        count(&server, "SELECT count(*) FROM mail_deliveries").await,
        0
    );
    assert_eq!(list(&server, &sam, "inbox").await.len(), 1);
}

#[tokio::test]
async fn drafts_are_only_their_writers() {
    let server = start().await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;
    let (_, draft) = server
        .api(
            &alex,
            "POST",
            "/drafts",
            Some(words(to(&[SAM]), "Gift", "x")),
        )
        .await;
    let id = draft["id"].as_str().unwrap();
    let file = format!("/drafts/{id}/files?name=a.txt");
    server.upload(&alex, &file, "text/plain", b"a").await;
    let mut save = words(to(&[ALEX]), "Mine", "Mine");
    save["version"] = json!(1);
    for (method, path, body) in [
        ("GET", format!("/drafts/{id}"), None),
        ("PUT", format!("/drafts/{id}"), Some(save)),
        ("DELETE", format!("/drafts/{id}"), None),
        ("DELETE", format!("/drafts/{id}/files/1"), None),
        (
            "POST",
            format!("/drafts/{id}/files/drive"),
            Some(json!({ "items": [] })),
        ),
        (
            "POST",
            format!("/drafts/{id}/send"),
            Some(json!({ "version": 1 })),
        ),
        ("GET", format!("/messages/{id}/parts/1"), None),
    ] {
        // An empty list of files adds none to anyone's.
        let expected = match path.ends_with("drive") {
            true => StatusCode::CREATED,
            false => StatusCode::NOT_FOUND,
        };
        let (status, answer) = server.api(&sam, method, &path, body.clone()).await;
        assert_eq!(status, expected, "{method} {path}: {answer}");
        let (status, _, _) = server.send(None, method, &path, body.as_ref()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    let (status, _) = server.upload(&sam, &file, "text/plain", b"b").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Answering a message takes having it.
    let theirs = server.deliver(server.alex, "Subject: Hi\r\n\r\nHi").await;
    let mut answer = words(to(&[ALEX]), "Re: Hi", "Yes");
    answer["answers"] = json!({
        "message": theirs, "how": "forward", "intro": "", "quote": true
    });
    let (status, _) = server.api(&sam, "POST", "/drafts", Some(answer)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, people) = server.api(&sam, "GET", "/people", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(people["people"][0]["address"], ALEX);
    assert_eq!(people["people"][1]["me"], true);
    assert_eq!(people["hosts"], json!(["home.example.com"]));
}

#[tokio::test]
async fn a_forward_keeps_pictures_from_the_internet_and_an_answer_leaves_them_out() {
    let server = start().await;
    let sam = server.sign_in(server.sam).await;
    let theirs = server
        .deliver(
            server.sam,
            "From: Seeds <news@example.org>\r\nSubject: Sale\r\nContent-Type: text/html\r\n\r\n\
             <p><img src=\"https://cdn.example.org/seedlings.png\" alt=\"Seedlings\">Tomatoes.</p>",
        )
        .await;
    for (how, kept) in [("forward", true), ("reply", false)] {
        let mut draft = words(to(&[ALEX]), how, "See this");
        draft["answers"] = json!({ "message": theirs, "how": how, "intro": "", "quote": true });
        let (status, sent) = send(&server, &sam, draft).await;
        assert!(status.is_success(), "{sent}");
        let rows = list(&server, &sam, "sent").await;
        let row = rows.iter().find(|row| row["subject"] == how).unwrap();
        let opened = open(&server, &sam, "sent", &row["id"]).await;
        let whole = original(&server, &sam, &opened["messages"][0]["id"]).await;
        assert_eq!(
            whole.contains("https://cdn.example.org/seedlings.png"),
            kept,
            "{how}: {whole}"
        );
    }
}
