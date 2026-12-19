//! Aliases, groups' addresses, and catch-alls, as people on the server
//! write to each other.

mod common;

use std::sync::Arc;
use std::time::Duration;

use accordion_types::Role;
use axum::http::StatusCode;
use common::world::{HERE, World};
use common::{Server, person, start_in};
use serde_json::{Value, json};

const SENDER: &str = "mail.home.example.com";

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

/// A server with `example.com` on and its mail coming here, so an address
/// nobody has there is nobody's.
async fn set_up() -> (Arc<World>, Server, String, String) {
    let world = World::new();
    world.manage("example.com");
    world.set_addresses(SENDER, &[HERE]);
    world.mail_goes("example.com", &[(1, "aspmx.l.google.com")]);
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;
    ok(
        &server,
        &alex,
        "POST",
        "/domains",
        Some(json!({ "name": "example.com" })),
    )
    .await;
    ok(&server, &alex, "POST", "/domains/example.com/records", None).await;
    let path = "/domains/example.com/addresses";
    let people = ok(&server, &alex, "GET", path, None).await;
    ok(&server, &alex, "PUT", path, Some(people)).await;
    ok(
        &server,
        &alex,
        "POST",
        "/domains/example.com/receiving",
        None,
    )
    .await;
    (world, server, alex, sam)
}

/// Writes and sends a message, and returns the answer to sending it.
async fn send(
    server: &Server,
    bearer: &str,
    from: Option<&str>,
    to: &str,
    subject: &str,
) -> (StatusCode, Value) {
    let draft = json!({
        "to": [{ "name": null, "address": to }],
        "subject": subject,
        "html": "<div>Hello</div>",
        "text": "Hello",
        "from": from,
    });
    let (status, saved) = server.api(bearer, "POST", "/drafts", Some(draft)).await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    server
        .api(
            bearer,
            "POST",
            &path,
            Some(json!({ "version": saved["version"] })),
        )
        .await
}

async fn sent(server: &Server, bearer: &str, from: Option<&str>, to: &str, subject: &str) {
    let (status, answer) = send(server, bearer, from, to, subject).await;
    assert_eq!(status, StatusCode::OK, "{to}: {answer}");
}

/// The subjects in someone's list, once it has `count`.
async fn subjects(server: &Server, bearer: &str, list: &str, count: usize) -> Vec<String> {
    let mut found = Vec::new();
    for _ in 0..200 {
        let answer = ok(
            server,
            bearer,
            "GET",
            &format!("/conversations?in={list}"),
            None,
        )
        .await;
        found = answer["conversations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["subject"].as_str().unwrap_or_default().to_owned())
            .collect();
        if found.len() == count && found.iter().all(|subject| !subject.is_empty()) {
            found.sort();
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{list} never had {count}: {found:?}");
}

/// The last message of the conversation with `subject` in `list`.
async fn opened(server: &Server, bearer: &str, list: &str, subject: &str) -> Value {
    let answer = ok(
        server,
        bearer,
        "GET",
        &format!("/conversations?in={list}"),
        None,
    )
    .await;
    let row = answer["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["subject"] == subject)
        .unwrap_or_else(|| panic!("no {subject} in {list}: {answer}"))
        .clone();
    let path = format!("/conversations/{}?in={list}", row["id"].as_str().unwrap());
    let opened = ok(server, bearer, "GET", &path, None).await;
    opened["messages"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone()
}

async fn original(server: &Server, bearer: &str, message: &Value) -> String {
    let path = format!("/messages/{}/original", message["id"].as_str().unwrap());
    let (status, _, bytes) = server.send(Some(bearer), "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn people_add_their_own_aliases_and_send_from_them() {
    let (_world, server, alex, sam) = set_up().await;
    let mine = ok(&server, &sam, "GET", "/aliases", None).await;
    assert_eq!(mine["address"], "sam@example.com");
    assert_eq!(mine["aliases"], json!([]));
    assert_eq!(mine["domains"], json!(["example.com"]));
    assert_eq!(mine["limit"], 20);

    let add = |address: &str| json!({ "address": address });
    assert_eq!(
        status(
            &server,
            &sam,
            "POST",
            "/aliases",
            add("Sam.Lee@Example.com")
        )
        .await,
        StatusCode::CREATED
    );
    for (address, wanted) in [
        ("sam.lee@example.com", StatusCode::CONFLICT),
        // Someone's address, and one only the server's admin reads.
        ("alex@example.com", StatusCode::CONFLICT),
        ("postmaster@example.com", StatusCode::BAD_REQUEST),
        ("sam lee@example.com", StatusCode::BAD_REQUEST),
        ("sam+news@example.com", StatusCode::BAD_REQUEST),
        ("sam.lee", StatusCode::BAD_REQUEST),
        ("sam.lee@example.org", StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            status(&server, &sam, "POST", "/aliases", add(address)).await,
            wanted,
            "{address}"
        );
    }
    let mine = ok(&server, &sam, "GET", "/aliases", None).await;
    assert_eq!(mine["aliases"], json!(["sam.lee@example.com"]));
    // Someone new doesn't take an alias as their address.
    let jo_alias = add("jo@example.com");
    assert_eq!(
        status(&server, &sam, "POST", "/aliases", jo_alias).await,
        StatusCode::CREATED
    );
    let jo = person(&server.services.identity, "jo", Role::User).await;
    let jo = server.sign_in(jo).await;
    let theirs = ok(&server, &jo, "GET", "/aliases", None).await;
    assert_eq!(theirs["address"], "jo2@example.com");
    let path = "/aliases/jo@example.com";
    assert_eq!(
        server.api(&sam, "DELETE", path, None).await.0,
        StatusCode::NO_CONTENT
    );
    let people = ok(&server, &sam, "GET", "/people", None).await;
    assert_eq!(people["sends_from"], json!(["sam.lee@example.com"]));

    // The alias reaches Sam, and so does anything after a +.
    sent(&server, &alex, None, "sam.lee@example.com", "To the alias").await;
    sent(&server, &alex, None, "sam+shop@example.com", "Tagged").await;
    sent(
        &server,
        &alex,
        None,
        "sam.lee+x@example.com",
        "Tagged alias",
    )
    .await;
    sent(&server, &alex, None, "sam@example.com", "Plain").await;
    assert_eq!(
        subjects(&server, &sam, "inbox", 4).await,
        ["Plain", "Tagged", "Tagged alias", "To the alias"]
    );
    // An answer goes from the alias the message came to.
    let message = opened(&server, &sam, "inbox", "To the alias").await;
    assert_eq!(message["answer_from"], "sam.lee@example.com");
    for subject in ["Plain", "Tagged"] {
        let message = opened(&server, &sam, "inbox", subject).await;
        assert!(message.get("answer_from").is_none(), "{subject}: {message}");
    }
    // Searching for Sam finds what came to the alias.
    let found = ok(
        &server,
        &sam,
        "GET",
        "/conversations?in=all&to=sam@example.com",
        None,
    )
    .await;
    let found = found["conversations"].as_array().unwrap();
    assert!(
        found.iter().any(|row| row["subject"] == "To the alias"),
        "{found:?}"
    );

    // Sam sends from it, and nobody sends from someone else's.
    sent(
        &server,
        &sam,
        Some("sam.lee@example.com"),
        "alex@example.com",
        "From the alias",
    )
    .await;
    assert_eq!(
        subjects(&server, &alex, "inbox", 1).await,
        ["From the alias"]
    );
    let message = opened(&server, &alex, "inbox", "From the alias").await;
    assert_eq!(message["from"]["address"], "sam.lee@example.com");
    assert!(
        original(&server, &alex, &message)
            .await
            .contains("@example.com>")
    );
    let (said, answer) = send(
        &server,
        &sam,
        Some("alex@example.com"),
        "alex@example.com",
        "Pretending",
    )
    .await;
    assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");

    // An admin can't give someone else Sam's alias as their address.
    let path = "/domains/example.com/addresses";
    let mut people = ok(&server, &alex, "GET", path, None).await;
    for one in people["people"].as_array_mut().unwrap() {
        if one["name"] == "alex" {
            one["name"] = json!("sam.lee");
        }
    }
    let (said, answer) = server.api(&alex, "PUT", path, Some(people)).await;
    assert_eq!(said, StatusCode::CONFLICT, "{answer}");
    assert!(
        answer.to_string().contains("sam.lee@example.com"),
        "{answer}"
    );

    // Only Sam takes it away, and then it reaches nobody.
    let path = "/aliases/sam.lee@example.com";
    assert_eq!(
        server.api(&alex, "DELETE", path, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        server.api(&sam, "DELETE", path, None).await.0,
        StatusCode::NO_CONTENT
    );
    let (said, answer) = send(&server, &alex, None, "sam.lee@example.com", "Gone").await;
    assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let (said, _) = send(
        &server,
        &sam,
        Some("sam.lee@example.com"),
        "alex@example.com",
        "Gone",
    )
    .await;
    assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY);

    // Up to 20 each, and only admins give anyone else one.
    for number in 0..20 {
        let address = format!("sam{number}x@example.com");
        assert_eq!(
            status(&server, &sam, "POST", "/aliases", add(&address)).await,
            StatusCode::CREATED
        );
    }
    assert_eq!(
        status(&server, &sam, "POST", "/aliases", add("more@example.com")).await,
        StatusCode::CONFLICT
    );
    let for_alex = json!({ "name": "boss", "person": server.alex });
    assert_eq!(
        status(
            &server,
            &sam,
            "POST",
            "/domains/example.com/aliases",
            for_alex.clone()
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(
            &server,
            &alex,
            "POST",
            "/domains/example.com/aliases",
            for_alex
        )
        .await,
        StatusCode::CREATED
    );
    let listed = ok(&server, &alex, "GET", "/domains/example.com/aliases", None).await;
    let names: Vec<&str> = listed["aliases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 21);
    assert!(names.contains(&"boss"));
    let path = "/domains/example.com/aliases/boss";
    assert_eq!(
        server.api(&sam, "DELETE", path, None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server.api(&alex, "DELETE", path, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        server.api(&alex, "DELETE", path, None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_groups_address_reaches_everyone_in_it() {
    let (_world, server, alex, sam) = set_up().await;
    let identity = &server.services.identity;
    let kim = person(identity, "kim", Role::User).await;
    let lee = person(identity, "lee", Role::User).await;
    let kim_bearer = server.sign_in(kim).await;
    let family = identity
        .make_group("Family", &[server.alex, server.sam, kim, lee])
        .await
        .unwrap();
    identity.turn_off_member(lee).await.unwrap();

    let path = "/domains/example.com/aliases";
    for (body, wanted) in [
        (
            json!({ "name": "family", "group": family.id }),
            StatusCode::CREATED,
        ),
        (
            json!({ "name": "family", "group": family.id }),
            StatusCode::CONFLICT,
        ),
        (
            json!({ "name": "both", "group": family.id, "person": server.sam }),
            StatusCode::BAD_REQUEST,
        ),
        (json!({ "name": "none" }), StatusCode::BAD_REQUEST),
        (
            json!({ "name": "made-up", "group": uuid::Uuid::new_v4() }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "name": "made-up", "person": uuid::Uuid::new_v4() }),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            status(&server, &alex, "POST", path, body.clone()).await,
            wanted,
            "{body}"
        );
    }
    assert_eq!(
        status(
            &server,
            &sam,
            "POST",
            path,
            json!({ "name": "kids", "group": family.id })
        )
        .await,
        StatusCode::FORBIDDEN
    );
    let mine = ok(&server, &sam, "GET", "/aliases", None).await;
    assert_eq!(
        mine["groups"],
        json!([{ "address": "family@example.com", "name": "Family" }])
    );
    let people = ok(&server, &sam, "GET", "/people", None).await;
    assert_eq!(
        people["groups"],
        json!([{ "address": "family@example.com", "name": "Family" }])
    );

    // Everyone in it gets a copy but the sender, who has it in Sent.
    sent(&server, &alex, None, "family@example.com", "Dinner").await;
    assert_eq!(subjects(&server, &sam, "inbox", 1).await, ["Dinner"]);
    assert_eq!(subjects(&server, &kim_bearer, "inbox", 1).await, ["Dinner"]);
    assert_eq!(subjects(&server, &alex, "sent", 1).await, ["Dinner"]);
    assert_eq!(
        subjects(&server, &alex, "inbox", 0).await,
        Vec::<String>::new()
    );
    // Someone whose account is turned off gets nothing.
    let lees: i64 = server
        .services
        .db
        .read(move |conn| {
            conn.query_row(
                "SELECT count(*) FROM mail_messages WHERE owner_id = ?1",
                [lee.as_uuid()],
                |row| row.get(0),
            )
        })
        .await
        .unwrap();
    assert_eq!(lees, 0);
    let message = opened(&server, &sam, "inbox", "Dinner").await;
    assert_eq!(message["to"][0]["name"], "Family");
    // Answers go from people's own addresses, never the group's.
    assert!(message.get("answer_from").is_none(), "{message}");
    let (said, _) = send(
        &server,
        &sam,
        Some("family@example.com"),
        "alex@example.com",
        "As the family",
    )
    .await;
    assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY);

    // Nobody can take the group's address as an alias, and it goes with the
    // group.
    let taken = json!({ "address": "family@example.com" });
    assert_eq!(
        status(&server, &sam, "POST", "/aliases", taken).await,
        StatusCode::CONFLICT
    );
    identity.delete_group(family.id).await.unwrap();
    let (said, _) = send(&server, &alex, None, "family@example.com", "Again").await;
    assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY);
    let listed = ok(&server, &alex, "GET", path, None).await;
    assert_eq!(listed["aliases"], json!([]));

    // A group with nobody in it reaches nobody.
    let empty = identity.make_group("Empty", &[]).await.unwrap();
    let body = json!({ "name": "empty", "group": empty.id });
    assert_eq!(
        status(&server, &alex, "POST", path, body).await,
        StatusCode::CREATED
    );
    let (said, _) = send(&server, &alex, None, "empty@example.com", "Anyone?").await;
    assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY);

    // Nobody has an alias at a domain that's still being set up.
    ok(
        &server,
        &alex,
        "POST",
        "/domains",
        Some(json!({ "name": "example.net" })),
    )
    .await;
    let early = json!({ "address": "sam@example.net" });
    assert_eq!(
        status(&server, &sam, "POST", "/aliases", early).await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_catch_all_takes_mail_for_addresses_nobody_has() {
    let (_world, server, alex, sam) = set_up().await;
    let kim = person(&server.services.identity, "kim", Role::User).await;
    let kim = server.sign_in(kim).await;
    let (said, _) = send(&server, &alex, None, "anything@example.com", "Lost").await;
    assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY);

    let path = "/domains/example.com/catch-all";
    assert_eq!(
        status(&server, &sam, "PUT", path, json!({ "person": server.sam })).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(
            &server,
            &alex,
            "PUT",
            path,
            json!({ "person": uuid::Uuid::new_v4() })
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        status(&server, &alex, "PUT", path, json!({ "person": server.sam })).await,
        StatusCode::NO_CONTENT
    );
    let listed = ok(&server, &alex, "GET", "/domains/example.com/aliases", None).await;
    assert_eq!(listed["catch_all"], json!(server.sam));
    assert_eq!(listed["receiving"], true);
    let mine = ok(&server, &sam, "GET", "/aliases", None).await;
    assert_eq!(mine["catch_all"], json!(["example.com"]));
    let people = ok(&server, &kim, "GET", "/people", None).await;
    assert_eq!(people["caught"], json!(["example.com"]));

    // Until the domain's mail comes here, it takes nothing.
    let receiving = "/domains/example.com/receiving";
    ok(&server, &alex, "DELETE", receiving, None).await;
    let people = ok(&server, &kim, "GET", "/people", None).await;
    assert_eq!(people["caught"], json!([]));
    let (said, _) = send(
        &server,
        &sam,
        Some("else@example.com"),
        "alex@example.com",
        "Early",
    )
    .await;
    assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY);
    ok(&server, &alex, "POST", receiving, None).await;

    // It takes what nobody has, and never what someone does.
    sent(&server, &alex, None, "anything@example.com", "Caught").await;
    sent(&server, &alex, None, "kim+x@example.com", "For Kim").await;
    assert_eq!(subjects(&server, &sam, "inbox", 1).await, ["Caught"]);
    assert_eq!(subjects(&server, &kim, "inbox", 1).await, ["For Kim"]);

    // Sam answers from the address it came to, and only Sam can.
    let message = opened(&server, &sam, "inbox", "Caught").await;
    assert_eq!(message["answer_from"], "anything@example.com");
    sent(
        &server,
        &sam,
        Some("anything@example.com"),
        "alex@example.com",
        "Re: Caught",
    )
    .await;
    assert_eq!(subjects(&server, &alex, "inbox", 1).await, ["Re: Caught"]);
    let message = opened(&server, &alex, "inbox", "Re: Caught").await;
    assert_eq!(message["from"]["address"], "anything@example.com");
    for (bearer, from) in [
        (&sam, "kim@example.com"),
        (&sam, "kim+x@example.com"),
        (&kim, "other@example.com"),
    ] {
        let (said, _) = send(
            &server,
            bearer,
            Some(from),
            "alex@example.com",
            "Pretending",
        )
        .await;
        assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY, "{from}");
    }

    // Turned off, mail for addresses nobody has goes nowhere again.
    assert_eq!(
        status(&server, &alex, "PUT", path, json!({ "person": null })).await,
        StatusCode::NO_CONTENT
    );
    let people = ok(&server, &kim, "GET", "/people", None).await;
    assert_eq!(people["caught"], json!([]));
    let (said, _) = send(&server, &alex, None, "anything@example.com", "Lost again").await;
    assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY);
    let (said, _) = send(
        &server,
        &sam,
        Some("anything@example.com"),
        "alex@example.com",
        "Late",
    )
    .await;
    assert_eq!(said, StatusCode::UNPROCESSABLE_ENTITY);
}
