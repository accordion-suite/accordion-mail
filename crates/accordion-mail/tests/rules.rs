//! Rules for new mail, **Run now**, and forwarding.

mod common;

use std::sync::Arc;
use std::time::Duration;

use accordion_types::Role;
use axum::http::StatusCode;
use common::world::{HERE, Post, World};
use common::{Server, person, start_in};
use serde_json::{Value, json};

const SENDER: &str = "mail.home.example.com";
const GMAIL: &str = "mx.google.com";
const GMAIL_AT: &str = "203.0.113.25";

async fn ok(server: &Server, bearer: &str, method: &str, path: &str, body: Option<Value>) -> Value {
    let (status, answer) = server.api(bearer, method, path, body).await;
    assert!(status.is_success(), "{method} {path}: {status} {answer}");
    answer
}

async fn status(
    server: &Server,
    bearer: &str,
    method: &str,
    path: &str,
    body: Value,
) -> StatusCode {
    server.api(bearer, method, path, Some(body)).await.0
}

/// A server with `example.com` on and everyone's addresses there, and
/// Gmail in the world.
async fn set_up() -> (Arc<World>, Arc<Post>, Server, String, String) {
    let world = World::new();
    world.manage("example.com");
    world.set_addresses(SENDER, &[HERE]);
    world.mail_goes("example.com", &[(1, "aspmx.l.google.com")]);
    world.mail_goes("gmail.com", &[(10, GMAIL)]);
    let gmail = world.serve(GMAIL, GMAIL_AT, Post::default()).await;
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;
    let added = json!({ "name": "example.com" });
    ok(&server, &alex, "POST", "/domains", Some(added)).await;
    ok(&server, &alex, "POST", "/domains/example.com/records", None).await;
    let path = "/domains/example.com/addresses";
    let people = ok(&server, &alex, "GET", path, None).await;
    ok(&server, &alex, "PUT", path, Some(people)).await;
    (world, gmail, server, alex, sam)
}

async fn sent(server: &Server, bearer: &str, to: &str, subject: &str, text: &str) {
    let draft = json!({
        "to": [{ "name": null, "address": to }],
        "subject": subject,
        "html": format!("<div>{text}</div>"),
        "text": text,
    });
    let saved = ok(server, bearer, "POST", "/drafts", Some(draft)).await;
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    let version = json!({ "version": saved["version"] });
    ok(server, bearer, "POST", &path, Some(version)).await;
}

/// The rows of one of someone's lists, once Mail has nothing left to do.
async fn rows(server: &Server, bearer: &str, list: &str) -> Vec<Value> {
    server.settle().await;
    let answer = ok(
        server,
        bearer,
        "GET",
        &format!("/conversations?{list}"),
        None,
    )
    .await;
    answer["conversations"].as_array().unwrap().clone()
}

async fn subjects(server: &Server, bearer: &str, list: &str) -> Vec<String> {
    let mut found: Vec<String> = rows(server, bearer, list)
        .await
        .iter()
        .map(|row| row["subject"].as_str().unwrap().to_owned())
        .collect();
    found.sort();
    found
}

/// The row with `subject` in a list.
async fn row(server: &Server, bearer: &str, list: &str, subject: &str) -> Value {
    rows(server, bearer, list)
        .await
        .into_iter()
        .find(|row| row["subject"] == subject)
        .unwrap_or_else(|| panic!("no {subject} in {list}"))
}

async fn add_rule(server: &Server, bearer: &str, rule: Value) -> String {
    let added = ok(server, bearer, "POST", "/rules", Some(rule)).await;
    added["id"].as_str().unwrap().to_owned()
}

/// Waits until `count` messages are in someone's list.
async fn arrive(server: &Server, bearer: &str, list: &str, count: usize) {
    for _ in 0..200 {
        if rows(server, bearer, list).await.len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{list} never had {count}");
}

#[tokio::test]
async fn rules_run_in_order_on_new_mail() {
    let (_world, _gmail, server, alex, sam) = set_up().await;
    let news = ok(
        &server,
        &sam,
        "POST",
        "/labels",
        Some(json!({ "name": "News" })),
    )
    .await;
    let news = news["id"].clone();
    let first = add_rule(
        &server,
        &sam,
        json!({
            "name": "News from Alex",
            "when": { "from": "alex", "subject": "news" },
            "then": { "label": news, "archive": true, "read": true },
            "stop": true,
        }),
    )
    .await;
    add_rule(
        &server,
        &sam,
        json!({
            "name": "Budgets",
            "when": { "words": "budget" },
            "then": { "star": true },
        }),
    )
    .await;
    let off = add_rule(
        &server,
        &sam,
        json!({
            "name": "Turned off",
            "on": false,
            "when": { "from": "alex" },
            "then": { "trash": true },
        }),
    )
    .await;
    add_rule(
        &server,
        &sam,
        json!({
            "name": "Deals",
            "when": { "subject": "deals", "without": "invoice" },
            "then": { "tab": "promotions" },
        }),
    )
    .await;

    let to = "sam@example.com";
    sent(&server, &alex, to, "Weekly news", "The budget is in.").await;
    sent(&server, &alex, to, "Budget plan", "Here's the budget.").await;
    sent(&server, &alex, to, "Hello", "Just saying hello.").await;
    sent(&server, &alex, to, "Big deals", "Half price.").await;
    sent(&server, &alex, to, "Deals", "The invoice is attached.").await;
    // What Sam sends themselves goes through them too.
    sent(&server, &sam, to, "My budget", "For me.").await;
    arrive(&server, &sam, "in=all", 6).await;
    assert_eq!(
        row(&server, &sam, "in=inbox", "My budget").await["starred"],
        true
    );

    assert_eq!(
        subjects(&server, &sam, "in=inbox").await,
        ["Big deals", "Budget plan", "Deals", "Hello", "My budget"]
    );
    // The first rule stopped the rest, so the news isn't starred.
    let weekly = row(&server, &sam, "in=archive", "Weekly news").await;
    assert_eq!(weekly["unread"], false);
    assert_eq!(weekly["starred"], false);
    assert_eq!(weekly["labels"], json!([news]));
    assert_eq!(
        row(&server, &sam, "in=inbox", "Budget plan").await["starred"],
        true
    );
    assert_eq!(
        subjects(&server, &sam, "in=inbox&tab=promotions").await,
        ["Big deals"]
    );
    // The bell rings for what's still new in Primary.
    let bell = ok(&server, &sam, "GET", "/bell", None).await;
    let mut rung: Vec<&str> = bell
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["subject"].as_str().unwrap())
        .collect();
    rung.sort_unstable();
    assert_eq!(rung, ["Budget plan", "Deals", "Hello"]);

    // A rule needs messages, something to do, and things of the person's.
    let alex_label = ok(
        &server,
        &alex,
        "POST",
        "/labels",
        Some(json!({ "name": "Mine" })),
    )
    .await;
    for (rule, wanted) in [
        (
            json!({ "name": "x", "when": {}, "then": { "read": true } }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "name": "x", "when": { "from": " , " }, "then": { "read": true } }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "name": "x", "when": { "from": "alex" }, "then": {} }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "name": " ", "when": { "from": "alex" }, "then": { "read": true } }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "name": "x", "when": { "from": "alex" }, "then": { "label": alex_label["id"] } }),
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(
            status(&server, &sam, "POST", "/rules", rule.clone()).await,
            wanted,
            "{rule}"
        );
    }

    // Their order is the person's, given whole.
    let listed = ok(&server, &sam, "GET", "/rules", None).await;
    let mut ids: Vec<Value> = listed["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].clone())
        .collect();
    assert_eq!(ids.len(), 4);
    assert_eq!(listed["limit"], 200);
    let some = json!({ "rules": [ids[0]] });
    assert_eq!(
        status(&server, &sam, "PUT", "/rules/order", some).await,
        StatusCode::CONFLICT
    );
    ids.reverse();
    ok(
        &server,
        &sam,
        "PUT",
        "/rules/order",
        Some(json!({ "rules": ids })),
    )
    .await;
    let listed = ok(&server, &sam, "GET", "/rules", None).await;
    assert_eq!(listed["rules"][3]["id"], first);
    assert_eq!(listed["rules"][1]["id"], off);

    // Deleting the label takes it out of the rules. One left with nothing
    // to do is turned off.
    let only_label = add_rule(
        &server,
        &sam,
        json!({ "name": "Label", "when": { "files": true }, "then": { "label": news } }),
    )
    .await;
    let path = format!("/labels/{}", news.as_str().unwrap());
    ok(&server, &sam, "DELETE", &path, None).await;
    let listed = ok(&server, &sam, "GET", "/rules", None).await;
    let find = |id: &str| -> Value {
        listed["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(find(&first)["then"]["label"], Value::Null);
    assert_eq!(find(&first)["on"], true);
    assert_eq!(find(&only_label)["on"], false);

    let path = format!("/rules/{off}");
    assert_eq!(
        server.api(&sam, "DELETE", &path, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        server.api(&sam, "DELETE", &path, None).await.0,
        StatusCode::NOT_FOUND
    );
    // Rules are each person's own.
    let path = format!("/rules/{first}");
    assert_eq!(
        server.api(&alex, "DELETE", &path, None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn run_now_changes_mail_already_here_and_can_be_undone() {
    let (_world, _gmail, server, alex, sam) = set_up().await;
    let kim = person(&server.services.identity, "kim", Role::User).await;
    let kim = server.sign_in(kim).await;
    let to = "sam@example.com";
    sent(&server, &alex, to, "Order 1", "Your receipt.").await;
    sent(&server, &alex, to, "Order 2", "Another receipt.").await;
    sent(&server, &alex, to, "Lunch", "Pizza?").await;
    sent(&server, &alex, to, "Old order", "An old receipt.").await;
    arrive(&server, &sam, "in=inbox", 4).await;
    // And what's only in Sent, which is the person's own.
    sent(
        &server,
        &sam,
        "alex@example.com",
        "Lost receipt",
        "My receipt?",
    )
    .await;
    // What's in Trash is left alone.
    let old = row(&server, &sam, "in=inbox", "Old order").await;
    let trash = json!({ "in": "inbox", "conversations": [old["id"]], "change": "trash" });
    ok(&server, &sam, "POST", "/changes", Some(trash)).await;

    ok(
        &server,
        &sam,
        "POST",
        "/forwards",
        Some(json!({ "address": "kim@example.com" })),
    )
    .await;
    let receipts = add_rule(
        &server,
        &sam,
        json!({
            "name": "Receipts",
            "when": { "words": "receipt" },
            "then": { "archive": true, "read": true, "star": true, "forward": "kim@example.com" },
        }),
    )
    .await;
    // Rules wait for new mail.
    assert_eq!(subjects(&server, &sam, "in=inbox").await.len(), 3);

    let path = format!("/rules/{receipts}/run");
    let ran = ok(&server, &sam, "POST", &path, None).await;
    assert_eq!(ran["matched"], 2);
    assert_eq!(ran["was"].as_array().unwrap().len(), 2);
    assert_eq!(subjects(&server, &sam, "in=inbox").await, ["Lunch"]);
    assert_eq!(subjects(&server, &sam, "in=trash").await, ["Old order"]);
    assert_eq!(
        row(&server, &sam, "in=sent", "Lost receipt").await["starred"],
        false
    );
    assert_eq!(
        subjects(&server, &sam, "in=archive").await,
        ["Order 1", "Order 2"]
    );
    // It never forwards.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(rows(&server, &kim, "in=inbox").await.is_empty());

    let undo = json!({ "was": ran["was"] });
    ok(&server, &sam, "POST", "/changes/undo", Some(undo)).await;
    assert_eq!(subjects(&server, &sam, "in=inbox").await.len(), 3);
    assert_eq!(
        row(&server, &sam, "in=inbox", "Order 1").await["unread"],
        true
    );

    // Running it again finds what's in Archive too, and a label's.
    let path = format!("/rules/{receipts}/run");
    ok(&server, &sam, "POST", &path, None).await;
    let ran = ok(&server, &sam, "POST", &path, None).await;
    assert_eq!(ran["matched"], 2);
    let path = format!("/rules/{}/run", "00000000-0000-0000-0000-000000000000");
    assert_eq!(
        server.api(&sam, "POST", &path, None).await.0,
        StatusCode::NOT_FOUND
    );
}

/// The code in the message that asks an address to confirm, on a line of
/// its own: a signature can have nine digits in a row.
fn code_in(message: &[u8]) -> String {
    let text = String::from_utf8_lossy(message);
    text.lines()
        .map(str::trim)
        .find(|line| line.len() == 9 && line.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or_else(|| panic!("no code in {text}"))
        .to_owned()
}

#[tokio::test]
async fn forwarding_needs_a_code_and_sends_mail_on_as_it_came() {
    let (_world, gmail, server, alex, sam) = set_up().await;
    let kim = person(&server.services.identity, "kim", Role::User).await;
    let kim = server.sign_in(kim).await;

    for (address, wanted) in [
        ("sam@example.com", StatusCode::BAD_REQUEST),
        ("not an address", StatusCode::BAD_REQUEST),
    ] {
        let body = json!({ "address": address });
        assert_eq!(
            status(&server, &sam, "POST", "/forwards", body).await,
            wanted,
            "{address}"
        );
    }
    let asked = ok(
        &server,
        &sam,
        "POST",
        "/forwards",
        Some(json!({ "address": "Lee@Gmail.com" })),
    )
    .await;
    assert_eq!(asked["address"], "lee@gmail.com");
    assert_eq!(asked["confirmed"], false);
    assert!(asked["asked_at"].is_string());
    let again = json!({ "address": "lee@gmail.com" });
    assert_eq!(
        status(&server, &sam, "POST", "/forwards", again).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let got = gmail.took(1).await.remove(0);
    assert_eq!(got.from, "sam@example.com");
    assert_eq!(got.to, ["lee@gmail.com"]);
    let code = code_in(&got.message);
    assert!(
        String::from_utf8_lossy(&got.message).contains("Confirm forwarding from sam@example.com")
    );
    // It's in Sam's Sent, as anything Sam sends is.
    assert_eq!(
        subjects(&server, &sam, "in=sent").await,
        ["Confirm forwarding from sam@example.com"]
    );

    let forward_all = json!({
        "name": "To Gmail",
        "when": { "from": "alex" },
        "then": { "forward": "lee@gmail.com" },
    });
    assert_eq!(
        status(&server, &sam, "POST", "/rules", forward_all.clone()).await,
        StatusCode::CONFLICT
    );
    let path = "/forwards/lee@gmail.com/confirm";
    let wrong = if code == "123456789" {
        "987654321"
    } else {
        "123456789"
    };
    assert_eq!(
        status(&server, &sam, "POST", path, json!({ "code": wrong })).await,
        StatusCode::BAD_REQUEST
    );
    let spaced = format!("{} {} {}", &code[..3], &code[3..6], &code[6..]);
    ok(&server, &sam, "POST", path, Some(json!({ "code": spaced }))).await;
    let listed = ok(&server, &sam, "GET", "/rules", None).await;
    assert_eq!(
        listed["forwards"],
        json!([{ "address": "lee@gmail.com", "confirmed": true, "asked_at": null }])
    );
    let to_gmail = add_rule(&server, &sam, forward_all).await;

    // Someone here needs no code.
    let kim_address = json!({ "address": "kim@example.com" });
    let added = ok(&server, &sam, "POST", "/forwards", Some(kim_address)).await;
    assert_eq!(added["confirmed"], true);
    add_rule(
        &server,
        &sam,
        json!({
            "name": "Family to Kim",
            "when": { "subject": "family" },
            "then": { "forward": "kim@example.com" },
        }),
    )
    .await;
    // Kim forwards it back, and Sam doesn't send it round again.
    ok(
        &server,
        &kim,
        "POST",
        "/forwards",
        Some(json!({ "address": "sam@example.com" })),
    )
    .await;
    add_rule(
        &server,
        &kim,
        json!({
            "name": "Back to Sam",
            "when": { "from": "sam, alex" },
            "then": { "forward": "sam@example.com" },
        }),
    )
    .await;

    sent(
        &server,
        &alex,
        "sam@example.com",
        "Family dinner",
        "Sunday?",
    )
    .await;
    let got = gmail.took(2).await.remove(1);
    assert_eq!(got.from, "sam@example.com");
    assert_eq!(got.to, ["lee@gmail.com"]);
    let text = String::from_utf8(got.message).unwrap();
    assert!(text.starts_with("DKIM-Signature: v=1;"), "{text}");
    assert!(text.contains("Subject: Family dinner"), "{text}");
    assert!(text.contains("<alex@example.com>"), "as it came: {text}");
    arrive(&server, &kim, "in=inbox", 1).await;
    arrive(&server, &sam, "in=inbox", 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    server.settle().await;
    assert_eq!(gmail.took(2).await.len(), 2);
    let kims = rows(&server, &kim, "in=inbox").await;
    assert_eq!(kims.len(), 1);
    assert_eq!(kims[0]["messages"], 1);

    // Stopping forwarding there takes it out of the rules, and the rule
    // left with nothing to do is turned off.
    ok(&server, &sam, "DELETE", "/forwards/lee@gmail.com", None).await;
    let listed = ok(&server, &sam, "GET", "/rules", None).await;
    let rule = listed["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["id"] == to_gmail.as_str())
        .unwrap()
        .clone();
    assert_eq!(rule["on"], false);
    assert_eq!(rule["then"]["forward"], Value::Null);
    assert_eq!(
        server
            .api(&sam, "DELETE", "/forwards/lee@gmail.com", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}
