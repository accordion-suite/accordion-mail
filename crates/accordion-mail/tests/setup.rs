//! Setting up mail apps: the records that let apps find the server, the
//! settings page, a profile for Apple devices, and Thunderbird's file.

mod common;

use std::sync::Arc;
use std::time::Duration;

use accordion_core::identity::AppPasswordUse;
use accordion_module::Internet;
use accordion_module::internet::ServiceRecord;
use axum::http::StatusCode;
use common::world::{HERE, World};
use common::{Server, start_in};
use serde_json::{Value, json};

const SENDER: &str = "mail.home.example.com";

async fn ok(server: &Server, bearer: &str, method: &str, path: &str, body: Option<Value>) -> Value {
    let (status, answer) = server.api(bearer, method, path, body).await;
    assert!(status.is_success(), "{method} {path}: {status} {answer}");
    answer
}

/// Waits until `done` holds, for what Mail does in the background.
async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never happened: {what}");
}

fn here(port: u16) -> Vec<ServiceRecord> {
    vec![ServiceRecord {
        priority: 0,
        weight: 1,
        port,
        target: "home.example.com".into(),
    }]
}

/// Whether the server answers for `name` with a certificate.
fn answers(world: &World, name: &str) -> bool {
    let answering = world.answering().borrow().clone();
    answering.ready && answering.names.iter().any(|one| one == name)
}

/// A world where `example.com`'s mail is at Google, and a server with
/// everyone's addresses there.
async fn set_up() -> (Arc<World>, Server, String) {
    let world = World::new();
    world.manage("example.com");
    world.set_addresses(SENDER, &[HERE]);
    world.mail_goes("example.com", &[(1, "aspmx.l.google.com")]);
    world.set_services(
        "_imaps._tcp.example.com",
        vec![ServiceRecord {
            priority: 0,
            weight: 1,
            port: 993,
            target: "imap.gmail.com".into(),
        }],
    );
    let server = start_in(&world).await;
    let bearer = server.sign_in(server.alex).await;
    ok(
        &server,
        &bearer,
        "POST",
        "/domains",
        Some(json!({ "name": "example.com" })),
    )
    .await;
    ok(
        &server,
        &bearer,
        "POST",
        "/domains/example.com/records",
        None,
    )
    .await;
    let path = "/domains/example.com/addresses";
    let people = ok(&server, &bearer, "GET", path, None).await;
    ok(&server, &bearer, "PUT", path, Some(people)).await;
    (world, server, bearer)
}

#[tokio::test]
async fn mail_apps_find_the_server_while_a_domains_mail_comes_here() {
    let (world, mut server, bearer) = set_up().await;

    // The server's own name, at once.
    until("the server's name has its records", || {
        world.services_at("_imaps._tcp.home.example.com") == here(993)
            && world.services_at("_submissions._tcp.home.example.com") == here(465)
            && world.services_at("_submission._tcp.home.example.com") == here(587)
            && world.alias_of("autoconfig.home.example.com").as_deref() == Some("home.example.com")
    })
    .await;
    assert!(answers(&world, "autoconfig.home.example.com"));
    // The domain's mail is still at Google, so its records stay.
    assert_eq!(
        world.services_at("_imaps._tcp.example.com")[0].target,
        "imap.gmail.com"
    );
    assert!(!answers(&world, "autoconfig.example.com"));
    let apps = ok(&server, &bearer, "GET", "/apps", None).await;
    assert_eq!(apps["address"], "alex@example.com");
    assert_eq!(apps["thunderbird"], false);

    ok(
        &server,
        &bearer,
        "POST",
        "/domains/example.com/receiving",
        None,
    )
    .await;
    until("the domain has mail apps' records", || {
        world.services_at("_imaps._tcp.example.com") == here(993)
            && world.services_at("_submission._tcp.example.com") == here(587)
            && world.alias_of("autoconfig.example.com").as_deref() == Some("home.example.com")
            && answers(&world, "autoconfig.example.com")
    })
    .await;
    let apps = ok(&server, &bearer, "GET", "/apps", None).await;
    assert_eq!(apps["host"], "home.example.com");
    assert_eq!(apps["listening"], true);
    assert_eq!(apps["imap_port"], 993);
    assert_eq!(apps["thunderbird"], true);

    // Thunderbird's file, which anyone can ask for.
    let (status, headers, body) = server
        .send(
            None,
            "GET",
            "/autoconfig?emailaddress=kim%40example.com",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/xml")
    );
    let config = String::from_utf8(body).unwrap();
    assert!(
        config.contains(r#"<emailProvider id="example.com">"#),
        "{config}"
    );
    assert!(config.contains("<domain>home.example.com</domain>"));
    assert!(config.contains("<hostname>home.example.com</hostname>"));
    assert!(config.contains("<username>%EMAILADDRESS%</username>"));
    assert!(!config.contains("kim"), "it names no one");
    let (_, _, body) = server
        .send(
            None,
            "GET",
            "/autoconfig?emailaddress=kim%40home.example.com",
            None,
        )
        .await;
    let config = String::from_utf8(body).unwrap();
    assert!(
        config.contains(r#"<emailProvider id="home.example.com">"#),
        "the address's own domain first: {config}"
    );

    ok(
        &server,
        &bearer,
        "DELETE",
        "/domains/example.com/receiving",
        None,
    )
    .await;
    until("the domain's records go", || {
        world.services_at("_imaps._tcp.example.com").is_empty()
            && world.alias_of("autoconfig.example.com").is_none()
            && !answers(&world, "autoconfig.example.com")
    })
    .await;
    assert_eq!(
        world.services_at("_imaps._tcp.home.example.com"),
        here(993),
        "the server's own stay"
    );

    // Another provider's records, made since, stay.
    world.set_services(
        "_imaps._tcp.example.com",
        vec![ServiceRecord {
            priority: 0,
            weight: 1,
            port: 993,
            target: "imap.fastmail.com".into(),
        }],
    );
    world.set_alias("autoconfig.example.com", "autoconfig.fastmail.com");
    server.restart().await;
    let bearer = server.sign_in(server.alex).await;
    until("Mail looked again", || {
        answers(&world, "autoconfig.home.example.com")
    })
    .await;
    ok(&server, &bearer, "GET", "/apps", None).await;
    assert_eq!(
        world.services_at("_imaps._tcp.example.com")[0].target,
        "imap.fastmail.com"
    );
    assert_eq!(
        world.alias_of("autoconfig.example.com").as_deref(),
        Some("autoconfig.fastmail.com")
    );

    // Taking the domain out takes mail apps' records with it.
    ok(
        &server,
        &bearer,
        "POST",
        "/domains/example.com/receiving",
        None,
    )
    .await;
    until("the domain has mail apps' records again", || {
        world.services_at("_imaps._tcp.example.com") == here(993)
            && answers(&world, "autoconfig.example.com")
    })
    .await;
    ok(&server, &bearer, "DELETE", "/domains/example.com", None).await;
    assert!(world.services_at("_imaps._tcp.example.com").is_empty());
    assert!(
        world
            .services_at("_submissions._tcp.example.com")
            .is_empty()
    );
    assert_eq!(world.alias_of("autoconfig.example.com"), None);
    until("the server stops answering for it", || {
        !answers(&world, "autoconfig.example.com") && answers(&world, "autoconfig.home.example.com")
    })
    .await;
}

#[tokio::test]
async fn setting_up_makes_a_password_and_a_profile_that_opens_once() {
    let (_world, server, bearer) = set_up().await;
    let iphone = ok(
        &server,
        &bearer,
        "POST",
        "/apps",
        Some(json!({ "device_name": "Alex's iPhone", "kind": "apple" })),
    )
    .await;
    assert_eq!(iphone["app_password"]["device_name"], "Alex's iPhone");
    let password = iphone["password"].as_str().unwrap().to_owned();
    assert_eq!(password.len(), 19, "four groups of four letters");
    let profile = &iphone["profile"];
    assert_eq!(profile["signed"], true);
    assert!(profile["qr_code"].as_str().unwrap().contains("<svg"));
    let link = profile["link"].as_str().unwrap();
    let token = link
        .strip_prefix("https://home.example.com/api/mail/apps/profiles/")
        .unwrap();
    assert_eq!(token.len(), 20);

    // Mail apps sign in with it, and nothing else does.
    let identity = &server.services.identity;
    let signed = identity
        .check_app_password("alex", &password, AppPasswordUse::Mail)
        .await
        .unwrap();
    assert_eq!(signed.unwrap().app_password.device_name, "Alex's iPhone");
    assert!(
        identity
            .check_app_password("alex", &password, AppPasswordUse::Dav)
            .await
            .unwrap()
            .is_none()
    );

    // The phone opens the link without signing in, once.
    let path = format!("/apps/profiles/{token}");
    let (status, headers, body) = server.send(None, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "application/x-apple-aspen-config");
    assert_eq!(headers["cache-control"], "no-store");
    let body = String::from_utf8(body).unwrap();
    let plist = body.strip_prefix("signed:").expect("signed by the server");
    assert!(plist.contains("<string>com.apple.mail.managed</string>"));
    assert!(plist.contains("<string>alex@example.com</string>"));
    assert!(plist.contains(&format!("<string>{}</string>", password.replace(' ', ""))));
    assert!(plist.contains("<string>home.example.com</string>"));
    let (status, _, _) = server.send(None, "GET", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a link works once");
    let (status, _, _) = server
        .send(None, "GET", "/apps/profiles/madeup", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let other = ok(
        &server,
        &bearer,
        "POST",
        "/apps",
        Some(json!({ "device_name": "Pixel", "kind": "other" })),
    )
    .await;
    assert!(other["profile"].is_null());
    assert_eq!(other["smtps_port"], 465);
    assert_eq!(other["submission_port"], 587);
    let (status, said) = server
        .api(
            &bearer,
            "POST",
            "/apps",
            Some(json!({ "device_name": "  ", "kind": "other" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{said}");

    // A sign-in from a while ago asks for the password again first.
    server
        .services
        .db
        .write(|tx| {
            tx.execute(
                "UPDATE identity_sessions SET authenticated_at = '2000-01-01T00:00:00.000Z'",
                [],
            )
        })
        .await
        .unwrap();
    let (status, said) = server
        .api(
            &bearer,
            "POST",
            "/apps",
            Some(json!({ "device_name": "Mac", "kind": "apple" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{said}");
    assert_eq!(said["code"], "password_needed");
    let made = identity.app_passwords(server.alex).await.unwrap();
    assert_eq!(made.len(), 2, "{made:?}");
}
