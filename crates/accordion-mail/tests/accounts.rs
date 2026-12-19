//! Other accounts of a person's: their mail copied here over IMAP, and
//! mail from their address sent through the account's own server.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use common::imap::Imap;
use common::world::{Cert, Post, World};
use common::{Server, start_in};
use serde_json::{Value, json};

const IMAP_HOST: &str = "imap.example.org";
const IMAP_AT: &str = "203.0.113.40";
const SMTP_HOST: &str = "smtp.example.org";
const SMTP_AT: &str = "203.0.113.41";
const ADDRESS: &str = "sam@example.org";
const PASSWORD: &str = "abcd efgh ijkl mnop";

async fn ok(server: &Server, bearer: &str, method: &str, path: &str, body: Option<Value>) -> Value {
    let (status, answer) = server.api(bearer, method, path, body).await;
    assert!(status.is_success(), "{method} {path}: {status} {answer}");
    answer
}

fn message(id: &str, from: &str, subject: &str, text: &str) -> String {
    format!(
        "Message-ID: <{id}>\nFrom: {from}\nTo: Sam <sam@example.org>\nSubject: {subject}\n\
         Date: Fri, 17 Jul 2026 02:44:25 +0000\nContent-Type: text/plain; charset=utf-8\n\n\
         {text}\n"
    )
}

/// A world with Sam's account at example.org: its IMAP server, and its
/// SMTP server, which takes mail from Sam with the app password.
async fn world(gmail: bool) -> (Arc<World>, Imap, Arc<Post>) {
    let world = World::new();
    let imap = Imap::new(IMAP_HOST, ADDRESS, PASSWORD, gmail);
    let post = Post {
        cert: Cert::Valid(SMTP_HOST.into()),
        auth: Some((ADDRESS, PASSWORD)),
        ..Post::default()
    };
    let post = world.serve(SMTP_HOST, SMTP_AT, post).await;
    (world, imap, post)
}

fn account(password: &str) -> Option<Value> {
    Some(json!({
        "address": "Sam@Example.org",
        "password": password,
        "servers": {
            "imap_host": IMAP_HOST, "imap_port": 993,
            "smtp_host": SMTP_HOST, "smtp_port": 587, "username": ADDRESS,
        },
    }))
}

/// The account's Inbox, from the sidebar.
async fn account_inbox(server: &Server, sam: &str) -> Value {
    let found = ok(server, sam, "GET", "/mailboxes", None).await;
    found["mailboxes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mailbox| mailbox["account"] == ADDRESS)
        .cloned()
        .expect("the account has an Inbox")
}

/// A mailbox, once it's there.
async fn mailbox_named(server: &Server, sam: &str, name: &str) -> Option<Value> {
    for _ in 0..100 {
        let found = ok(server, sam, "GET", "/mailboxes", None).await;
        let found = found["mailboxes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mailbox| mailbox["name"] == name)
            .cloned();
        if found.is_some() {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

/// The subjects of a list's conversations, once there are `count` and
/// they've been read.
async fn subjects(server: &Server, sam: &str, list: &str, count: usize) -> Vec<String> {
    let mut subjects = Vec::new();
    for _ in 0..300 {
        let found = ok(
            server,
            sam,
            "GET",
            &format!("/conversations?in={list}"),
            None,
        )
        .await;
        let rows = found["conversations"].as_array().unwrap();
        subjects = rows
            .iter()
            .map(|row| row["subject"].as_str().unwrap().to_owned())
            .collect();
        if rows.len() == count && rows.iter().all(|row| row["subject"] != "") {
            subjects.sort();
            return subjects;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{list} never had {count}: {subjects:?}");
}

async fn conversation_ids(server: &Server, sam: &str, list: &str) -> Vec<Value> {
    let found = ok(
        server,
        sam,
        "GET",
        &format!("/conversations?in={list}"),
        None,
    )
    .await;
    found["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].clone())
        .collect()
}

/// The account, as Settings shows it.
async fn the_account(server: &Server, sam: &str) -> Value {
    let found = ok(server, sam, "GET", "/accounts", None).await;
    found["accounts"][0].clone()
}

/// Has the account looked at now, and waits until a look that started
/// after has finished.
async fn fetch(server: &Server, sam: &str, imap: &Imap) {
    let id = the_account(server, sam).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let started = *imap.sessions.lock().unwrap();
    ok(server, sam, "POST", &format!("/accounts/{id}/fetch"), None).await;
    for _ in 0..300 {
        if *imap.finished.lock().unwrap() > started {
            // It notes how it went just after.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let now = the_account(server, sam).await;
            assert_eq!(now["problem"], Value::Null);
            assert_eq!(now["catching_up"], false);
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the account was never looked at");
}

async fn send_from(server: &Server, sam: &str, from: &str, to: &str, subject: &str) -> Value {
    let draft = json!({
        "to": [{ "name": null, "address": to }], "subject": subject,
        "html": "<div>Hi</div>", "text": "Hi", "from": from,
    });
    let saved = ok(server, sam, "POST", "/drafts", Some(draft)).await;
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    let version = json!({ "version": saved["version"] });
    ok(server, sam, "POST", &path, Some(version)).await
}

#[tokio::test]
async fn another_accounts_mail_comes_to_its_own_inbox() {
    let (world, imap, post) = world(false).await;
    imap.folder("INBOX", &["\\HasNoChildren"]);
    imap.folder("Sent", &["\\Sent"]);
    // Junk, by its flag rather than its name.
    imap.folder("Unwanted", &["\\Junk"]);
    imap.folder("Receipts", &[]);
    let lee = "Lee <lee@example.net>";
    imap.put(
        "INBOX",
        &["\\Seen"],
        &message("1@example.net", lee, "Lunch", "Tuesday?"),
    );
    imap.put(
        "INBOX",
        &[],
        &message("2@example.net", lee, "Plans", "This weekend"),
    );
    imap.put(
        "INBOX",
        &["\\Seen", "\\Flagged"],
        &message("3@example.net", lee, "Photos", "From the trip"),
    );
    imap.put(
        "Sent",
        &["\\Seen"],
        &message("4@example.org", "Sam <sam@example.org>", "Hello Lee", "Hi"),
    );
    imap.put(
        "Unwanted",
        &[],
        &message("5@spam.example", "Win <x@spam.example>", "Win", "Now"),
    );
    imap.put(
        "Receipts",
        &["\\Seen"],
        &message(
            "6@shop.example",
            "Shop <s@shop.example>",
            "Your order",
            "Thanks",
        ),
    );
    let imap = imap.serve(&world, IMAP_AT).await;
    let server = start_in(&world).await;
    let sam = server.sign_in(server.sam).await;

    // Accordion guesses where an address's servers are, knows the big
    // services, and turns away those that take only their own sign-in.
    let guess = ok(
        &server,
        &sam,
        "GET",
        "/accounts/guess?address=sam%40example.org",
        None,
    )
    .await;
    assert_eq!(guess["provider"], Value::Null);
    assert_eq!(guess["servers"]["imap_host"], IMAP_HOST);
    let gmail = ok(
        &server,
        &sam,
        "GET",
        "/accounts/guess?address=kim%40gmail.com",
        None,
    )
    .await;
    assert_eq!(gmail["provider"]["id"], "gmail");
    assert_eq!(gmail["servers"]["smtp_host"], "smtp.gmail.com");
    let (status, answer) = server
        .api(
            &sam,
            "GET",
            "/accounts/guess?address=kim%40hotmail.com",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        answer["error"].as_str().unwrap().contains("Outlook"),
        "{answer}"
    );

    // The wrong password adds nothing.
    let (status, answer) = server
        .api(&sam, "POST", "/accounts", account("wrong"))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .contains("didn't accept the password"),
        "{answer}"
    );
    assert_eq!(
        ok(&server, &sam, "GET", "/accounts", None).await["accounts"],
        json!([])
    );

    let (status, answer) = server
        .api(&sam, "POST", "/accounts", account(PASSWORD))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let (status, _) = server
        .api(&sam, "POST", "/accounts", account(PASSWORD))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Its Inbox is its own, Sent and folders come too, and Junk doesn't.
    let inbox = account_inbox(&server, &sam).await;
    let inbox_id = inbox["id"].as_str().unwrap().to_owned();
    assert_eq!(inbox["role"], Value::Null);
    assert_eq!(
        subjects(&server, &sam, &inbox_id, 3).await,
        ["Lunch", "Photos", "Plans"]
    );
    assert_eq!(subjects(&server, &sam, "sent", 1).await, ["Hello Lee"]);
    let receipts = mailbox_named(&server, &sam, "Receipts").await.unwrap();
    let receipts = receipts["id"].as_str().unwrap();
    assert_eq!(subjects(&server, &sam, receipts, 1).await, ["Your order"]);
    assert_eq!(subjects(&server, &sam, "all", 5).await.len(), 5);
    assert_eq!(subjects(&server, &sam, "starred", 1).await, ["Photos"]);
    assert_eq!(subjects(&server, &sam, "inbox", 0).await.len(), 0);
    assert_eq!(account_inbox(&server, &sam).await["count"], 1);
    fetch(&server, &sam, &imap).await;
    let account = the_account(&server, &sam).await;
    assert_eq!(account["address"], ADDRESS);
    assert_eq!(account["brought"], 5);
    assert!(account.get("password").is_none());

    // New mail comes, once, and rings the bell.
    imap.put(
        "INBOX",
        &[],
        &message("7@example.net", lee, "New here", "Hi again"),
    );
    fetch(&server, &sam, &imap).await;
    assert_eq!(subjects(&server, &sam, &inbox_id, 4).await.len(), 4);
    fetch(&server, &sam, &imap).await;
    assert_eq!(subjects(&server, &sam, "all", 6).await.len(), 6);
    let bell = ok(&server, &sam, "GET", "/bell", None).await;
    let rang: Vec<&str> = bell
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["subject"].as_str().unwrap())
        .collect();
    assert_eq!(rang, ["New here"]);

    // Archived, it leaves the account's Inbox, and Move to Inbox takes it
    // back there.
    let plans = conversation_ids(&server, &sam, &inbox_id).await;
    let change = json!({ "in": inbox_id, "conversations": [plans[0]], "change": "archive" });
    ok(&server, &sam, "POST", "/changes", Some(change)).await;
    assert_eq!(subjects(&server, &sam, &inbox_id, 3).await.len(), 3);
    let change = json!({ "in": "archive", "conversations": [plans[0]], "change": "inbox" });
    ok(&server, &sam, "POST", "/changes", Some(change)).await;
    assert_eq!(subjects(&server, &sam, &inbox_id, 4).await.len(), 4);
    assert_eq!(subjects(&server, &sam, "inbox", 0).await.len(), 0);

    // An answer goes from the account's address, through its server, and
    // into its Sent folder there, which doesn't bring it back.
    let path = format!(
        "/conversations/{}?in={inbox_id}",
        plans[0].as_str().unwrap()
    );
    let opened = ok(&server, &sam, "GET", &path, None).await;
    assert_eq!(opened["messages"][0]["account"], ADDRESS);
    send_from(&server, &sam, ADDRESS, "lee@example.net", "Re: News").await;
    let got = post.took(1).await;
    assert_eq!(
        got[0].signed_in,
        Some((ADDRESS.to_owned(), PASSWORD.to_owned()))
    );
    assert_eq!(got[0].from, ADDRESS);
    assert_eq!(got[0].to, ["lee@example.net"]);
    let text = String::from_utf8_lossy(&got[0].message).into_owned();
    assert!(text.contains("sam@example.org>"), "{text}");
    assert!(!text.contains("DKIM-Signature"), "{text}");
    for _ in 0..100 {
        if imap.messages("Sent").len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(imap.messages("Sent").len(), 2);
    fetch(&server, &sam, &imap).await;
    assert_eq!(
        subjects(&server, &sam, "sent", 2).await,
        ["Hello Lee", "Re: News"]
    );
    assert_eq!(the_account(&server, &sam).await["brought"], 6);

    // Its new mail runs through rules too, which keeps it out of the bell.
    let rule = json!({
        "name": "Sales",
        "when": { "subject": "sale" },
        "then": { "archive": true, "read": true },
    });
    ok(&server, &sam, "POST", "/rules", Some(rule)).await;
    imap.put(
        "INBOX",
        &[],
        &message("8@example.net", lee, "Big sale", "Today only"),
    );
    fetch(&server, &sam, &imap).await;
    assert_eq!(the_account(&server, &sam).await["brought"], 7);
    server.settle().await;
    assert_eq!(subjects(&server, &sam, &inbox_id, 4).await.len(), 4);
    let found = ok(&server, &sam, "GET", "/conversations?in=archive", None).await;
    let sale = found["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["subject"] == "Big sale")
        .cloned()
        .expect("archived");
    assert_eq!(sale["unread"], false);
    let bell = ok(&server, &sam, "GET", "/bell", None).await;
    assert!(!bell.to_string().contains("Big sale"), "{bell}");

    // Removed, its mail stays, and its Inbox becomes a label.
    let id = account["id"].as_str().unwrap();
    ok(&server, &sam, "DELETE", &format!("/accounts/{id}"), None).await;
    let label = mailbox_named(&server, &sam, ADDRESS).await.unwrap();
    assert_eq!(label["id"], inbox_id);
    assert!(label.get("account").is_none());
    assert_eq!(subjects(&server, &sam, &inbox_id, 4).await.len(), 4);
}

#[tokio::test]
async fn an_accounts_inbox_cant_be_renamed_or_deleted() {
    let (world, imap, _) = world(false).await;
    imap.folder("INBOX", &[]);
    imap.serve(&world, IMAP_AT).await;
    let server = start_in(&world).await;
    let sam = server.sign_in(server.sam).await;
    ok(&server, &sam, "POST", "/accounts", account(PASSWORD)).await;
    let inbox = account_inbox(&server, &sam).await;
    let path = format!("/labels/{}", inbox["id"].as_str().unwrap());
    let (status, _) = server
        .api(&sam, "PATCH", &path, Some(json!({ "name": "Other" })))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = server.api(&sam, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_server_that_cant_show_its_who_it_says_gets_no_password() {
    let (world, imap, _) = world(false).await;
    imap.folder("INBOX", &[]);
    imap.serve(&world, IMAP_AT).await;
    let server = start_in(&world).await;
    let sam = server.sign_in(server.sam).await;
    let mut wrong_name = account(PASSWORD).unwrap();
    // The certificate is for imap.example.org.
    world.set_addresses("mail.example.org", &[IMAP_AT]);
    wrong_name["servers"]["imap_host"] = json!("mail.example.org");
    let (status, answer) = server
        .api(&sam, "POST", "/accounts", Some(wrong_name))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        answer["error"].as_str().unwrap().contains("isn't valid"),
        "{answer}"
    );
}

#[tokio::test]
async fn gmails_labels_come_over_and_each_message_comes_once() {
    let (world, imap, post) = world(true).await;
    imap.folder("INBOX", &[]);
    imap.folder("[Gmail]", &["\\Noselect"]);
    imap.folder("[Gmail]/All Mail", &["\\All"]);
    imap.folder("[Gmail]/Sent Mail", &["\\Sent"]);
    imap.folder("[Gmail]/Drafts", &["\\Drafts"]);
    let lee = "Lee <lee@example.net>";
    let all = "[Gmail]/All Mail";
    imap.put_gmail(
        all,
        &[],
        &message("1@example.net", lee, "Invoice", "Attached"),
        Some((101, 900, &["\\Inbox", "Work/Invoices"])),
    );
    imap.put_gmail(
        all,
        &["\\Seen"],
        &message("2@example.net", lee, "Re: Invoice", "Paid"),
        Some((102, 900, &["Trips"])),
    );
    imap.put_gmail(
        all,
        &["\\Seen", "\\Draft"],
        &message(
            "3@example.org",
            "Sam <sam@example.org>",
            "Unfinished",
            "...",
        ),
        Some((103, 901, &["\\Draft"])),
    );
    imap.put_gmail(
        all,
        &["\\Seen"],
        &message(
            "4@example.org",
            "Sam <sam@example.org>",
            "Sent before",
            "Hi",
        ),
        Some((104, 902, &["\\Sent"])),
    );
    imap.put_gmail(
        all,
        &[],
        &message("5@example.net", lee, "From Takeout", "Already here"),
        Some((105, 903, &["\\Inbox", "\\Starred"])),
    );
    let imap = imap.serve(&world, IMAP_AT).await;
    let server = start_in(&world).await;
    let sam = server.sign_in(server.sam).await;
    // Takeout brought one of them already.
    ok(&server, &sam, "GET", "/mailboxes", None).await;
    let owner = server.sam;
    server
        .services
        .db
        .write(move |tx| {
            tx.execute(
                "INSERT INTO mail_imported (owner_id, source, key) VALUES (?1, 'gmail', '105')",
                [owner.as_uuid()],
            )
        })
        .await
        .unwrap();

    ok(&server, &sam, "POST", "/accounts", account(PASSWORD)).await;
    let inbox = account_inbox(&server, &sam).await;
    let inbox_id = inbox["id"].as_str().unwrap().to_owned();
    assert_eq!(subjects(&server, &sam, &inbox_id, 1).await, ["Invoice"]);
    fetch(&server, &sam, &imap).await;
    // Gmail's conversation stays one, drafts stay there, and labels come
    // nested as they were.
    assert_eq!(subjects(&server, &sam, "all", 2).await.len(), 2);
    assert_eq!(subjects(&server, &sam, "sent", 1).await, ["Sent before"]);
    let work = mailbox_named(&server, &sam, "Work/Invoices").await.unwrap();
    assert_eq!(
        subjects(&server, &sam, work["id"].as_str().unwrap(), 1)
            .await
            .len(),
        1
    );
    assert!(mailbox_named(&server, &sam, "Work").await.is_some());
    let trips = mailbox_named(&server, &sam, "Trips").await.unwrap();
    assert_eq!(
        subjects(&server, &sam, trips["id"].as_str().unwrap(), 1)
            .await
            .len(),
        1
    );
    assert_eq!(subjects(&server, &sam, "starred", 0).await.len(), 0);
    assert_eq!(the_account(&server, &sam).await["provider"]["id"], "gmail");

    // Gmail keeps its own copy of what's sent through it, so Accordion adds
    // none, and doesn't bring Gmail's back.
    send_from(&server, &sam, ADDRESS, "lee@example.net", "Thanks").await;
    let got = post.took(1).await;
    let text = String::from_utf8_lossy(&got[0].message).into_owned();
    let sent_id = text
        .lines()
        .find_map(|line| line.strip_prefix("Message-ID: <"))
        .unwrap()
        .trim_end_matches('>')
        .to_owned();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(imap.messages(all).len(), 5);
    imap.put_gmail(
        all,
        &["\\Seen"],
        &message(&sent_id, "Sam <sam@example.org>", "Thanks", "Hi"),
        Some((106, 904, &["\\Sent"])),
    );
    fetch(&server, &sam, &imap).await;
    assert_eq!(
        subjects(&server, &sam, "sent", 2).await,
        ["Sent before", "Thanks"]
    );
    assert_eq!(the_account(&server, &sam).await["brought"], 3);
}

#[tokio::test]
async fn nobody_reaches_anyone_elses_account() {
    let (world, imap, _) = world(false).await;
    imap.folder("INBOX", &[]);
    imap.put(
        "INBOX",
        &[],
        &message("1@example.net", "Lee <lee@example.net>", "Hi", "Hi"),
    );
    imap.serve(&world, IMAP_AT).await;
    let server = start_in(&world).await;
    let sam = server.sign_in(server.sam).await;
    let alex = server.sign_in(server.alex).await;
    ok(&server, &sam, "POST", "/accounts", account(PASSWORD)).await;
    let id = the_account(&server, &sam).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let inbox = account_inbox(&server, &sam).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    subjects(&server, &sam, &inbox, 1).await;

    assert_eq!(
        ok(&server, &alex, "GET", "/accounts", None).await["accounts"],
        json!([])
    );
    let found = ok(&server, &alex, "GET", "/mailboxes", None).await;
    assert!(!found.to_string().contains(ADDRESS));
    let cases = [
        (
            "PATCH",
            format!("/accounts/{id}"),
            Some(json!({ "password": PASSWORD })),
        ),
        ("POST", format!("/accounts/{id}/fetch"), None),
        ("DELETE", format!("/accounts/{id}"), None),
        ("GET", format!("/conversations?in={inbox}"), None),
    ];
    for (method, path, body) in &cases {
        let (status, _) = server.api(&alex, method, path, body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        let (status, _, _) = server.send(None, method, path, body.as_ref()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    for (method, path) in [
        ("GET", "/accounts"),
        ("GET", "/accounts/guess?address=a%40b.com"),
    ] {
        let (status, _, _) = server.send(None, method, path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    let (status, _, _) = server
        .send(None, "POST", "/accounts", account(PASSWORD).as_ref())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(the_account(&server, &sam).await["address"], ADDRESS);
}
