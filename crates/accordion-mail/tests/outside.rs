//! Setting up a domain, and sending to people on other servers.

mod common;

use std::borrow::Borrow;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use accordion_core::events::Action;
use accordion_module::internet::{Dane, LookupError, Tlsa};
use accordion_types::Role;
use axum::http::StatusCode;
use common::world::{Cert, Got, HERE, Post, Tls, World, authority};
use common::{Server, person, start, start_in};
use mail_auth::dkim::DomainKey;
use mail_auth::dns::cache::{DnsCache, NoCache, ResolverCache};
use mail_auth::dns::{DnssecStatus, Negative, RecordSet, TxtRecord, TxtRecordParser};
use mail_auth::spf::SpfRecord;
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{AuthenticatedMessage, MessageAuthenticator, Parameters};
use serde_json::{Value, json};

const GMAIL: &str = "mx.google.com";
const GMAIL_AT: &str = "203.0.113.25";
const SENDER: &str = "mail.home.example.com";

/// A world with Gmail in it, and `example.com`, whose mail is there.
async fn world() -> (Arc<World>, Arc<Post>) {
    let world = World::new();
    world.manage("example.com");
    world.set_texts(
        "example.com",
        &["check=1", "v=spf1 include:_spf.google.com ~all"],
    );
    world.set_addresses(SENDER, &[HERE]);
    world.set_addresses("20.provider.example", &[HERE]);
    world.set_name(HERE, "20.provider.example");
    world.mail_goes("example.com", &[(10, GMAIL)]);
    world.mail_goes("gmail.com", &[(10, GMAIL)]);
    let gmail = world.serve(GMAIL, GMAIL_AT, Post::default()).await;
    (world, gmail)
}

async fn ok(server: &Server, bearer: &str, method: &str, path: &str, body: Option<Value>) -> Value {
    let (status, answer) = server.api(bearer, method, path, body).await;
    assert!(status.is_success(), "{method} {path}: {status} {answer}");
    answer
}

/// Adds `example.com` and gives everyone their addresses at it.
async fn set_up(server: &Server, bearer: &str) {
    let added = json!({ "name": "example.com" });
    ok(server, bearer, "POST", "/domains", Some(added)).await;
    ok(server, bearer, "POST", "/domains/example.com/records", None).await;
    let people = ok(
        server,
        bearer,
        "GET",
        "/domains/example.com/addresses",
        None,
    )
    .await;
    let path = "/domains/example.com/addresses";
    ok(server, bearer, "PUT", path, Some(people)).await;
}

fn letter(to: &[&str], bcc: &[&str], text: &str) -> Value {
    let people = |list: &[&str]| -> Value {
        list.iter()
            .map(|address| json!({ "name": null, "address": address }))
            .collect()
    };
    json!({
        "to": people(to), "bcc": people(bcc), "subject": "Café",
        "html": format!("<div>{text}</div>"), "text": text,
    })
}

async fn send(server: &Server, bearer: &str, draft: Value) -> (StatusCode, Value) {
    let saved = ok(server, bearer, "POST", "/drafts", Some(draft)).await;
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    let version = json!({ "version": saved["version"] });
    server.api(bearer, "POST", &path, Some(version)).await
}

async fn sent(server: &Server, bearer: &str, draft: Value) -> Value {
    let (status, answer) = send(server, bearer, draft).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    answer
}

/// Who a conversation in Sent hasn't reached, once there's anyone or, with
/// `none`, once there isn't.
async fn undelivered(server: &Server, bearer: &str, sent: &Value, none: bool) -> Vec<Value> {
    let path = format!(
        "/conversations/{}?in=sent",
        sent["conversation"].as_str().unwrap()
    );
    for _ in 0..200 {
        let opened = ok(server, bearer, "GET", &path, None).await;
        let waiting = opened["messages"][0]["undelivered"].as_array().unwrap();
        if waiting.is_empty() == none {
            return waiting.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("it never {}", if none { "arrived" } else { "waited" });
}

/// The newest message in Inbox, once there are `count`.
async fn newest(server: &Server, bearer: &str, count: usize) -> String {
    for _ in 0..200 {
        let found = ok(server, bearer, "GET", "/conversations?in=inbox", None).await;
        let found = found["conversations"].as_array().unwrap();
        if found.len() == count && found[0]["preview"] != "" {
            let path = format!(
                "/conversations/{}?in=inbox",
                found[0]["id"].as_str().unwrap()
            );
            let opened = ok(server, bearer, "GET", &path, None).await;
            let last = opened["messages"].as_array().unwrap().last().unwrap();
            let path = format!("/messages/{}/original", last["id"].as_str().unwrap());
            let (_, _, bytes) = server.send(Some(bearer), "GET", &path, None).await;
            return String::from_utf8(bytes).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Inbox never had {count}");
}

/// Makes everything waiting due, as though `days` had gone by.
async fn later(server: &Server, days: u32) {
    server
        .services
        .db
        .write(move |tx| {
            tx.execute(
                "UPDATE mail_outside SET next_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 second'),
                     queued_at = strftime('%Y-%m-%dT%H:%M:%fZ', queued_at, ?1)",
                [format!("-{days} days")],
            )
        })
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap();
}

/// Makes what's waiting due after `days`, and has Mail look.
async fn after(server: &mut Server, days: u32) {
    server.stop_mail().await;
    later(server, days).await;
    server.start_mail().await;
}

/// Waits until what's waiting has been tried `times` times.
async fn tried(server: &Server, times: i64) {
    for _ in 0..200 {
        let most = count(server, "SELECT coalesce(max(tries), 0) FROM mail_outside").await;
        if most >= times {
            assert_eq!(most, times);
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("it was never tried {times} times");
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

// Checking messages as another server does, with the world's DNS.

type Find<V> = Box<dyn Fn(&str) -> Option<V> + Send + Sync>;

struct Ask<V>(Find<V>);

impl<V> ResolverCache<Box<str>, V> for Ask<V> {
    fn get<Q>(&self, name: &Q) -> Option<V>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        struct Name(Vec<u8>);
        impl Hasher for Name {
            fn finish(&self) -> u64 {
                0
            }
            fn write(&mut self, bytes: &[u8]) {
                self.0.extend(bytes.iter().filter(|byte| **byte != 0xff));
            }
        }
        let mut bytes = Name(Vec::new());
        name.hash(&mut bytes);
        (self.0)(String::from_utf8(bytes.0).unwrap().trim_end_matches('.'))
    }

    fn remove<Q>(&self, _: &Q) -> Option<V>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: V, _: Instant) {}
}

type Addresses = Result<RecordSet<Ipv4Addr>, Negative>;

struct Dns {
    txt: Ask<TxtRecord>,
    ipv4: Ask<Addresses>,
}

impl DnsCache for Dns {
    type Txt = Ask<TxtRecord>;
    type Ipv4 = Ask<Addresses>;
    type Mx = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(&self.txt)
    }
    fn mx(&self) -> Option<&Self::Mx> {
        None
    }
    fn ipv4(&self) -> Option<&Self::Ipv4> {
        Some(&self.ipv4)
    }
    fn ipv6(&self) -> Option<&Self::Ipv6> {
        None
    }
    fn ptr(&self) -> Option<&Self::Ptr> {
        None
    }
}

/// Whether `message`'s signature is right, and whether `from` may send from
/// [`HERE`].
async fn passes(world: &Arc<World>, got: &Got, message: &[u8]) -> (bool, bool) {
    let there = world.clone();
    let dns = Dns {
        txt: Ask(Box::new(move |name| {
            let texts = there.texts_at(name);
            let text = match name.contains("._domainkey.") {
                true => return Some(DomainKey::parse(texts.first()?.as_bytes()).into()),
                false => texts.into_iter().find(|text| text.starts_with("v=spf1"))?,
            };
            Some(SpfRecord::parse(text.as_bytes()).into())
        })),
        ipv4: Ask(Box::new(|name| {
            assert_eq!(name, SENDER);
            Some(Ok(RecordSet {
                records: Arc::from([HERE.parse().unwrap()]),
                dnssec_status: DnssecStatus::Indeterminate,
            }))
        })),
    };
    let checker = MessageAuthenticator::new_system_conf().unwrap();
    let parsed = AuthenticatedMessage::parse(message).unwrap();
    let signatures = checker
        .verify_dkim(Parameters::new(&parsed).with_cache(&dns))
        .await;
    let here: IpAddr = HERE.parse().unwrap();
    let spf = checker
        .verify_spf(
            Parameters::new(SpfParameters::mail_from(here, &got.hello, GMAIL, &got.from))
                .with_cache(&dns),
        )
        .await;
    let signed = !signatures.is_empty()
        && signatures
            .iter()
            .all(|one| *one.result() == mail_auth::DkimResult::Pass);
    (signed, spf.result() == mail_auth::SpfResult::Pass)
}

#[tokio::test]
async fn a_domain_is_set_up_and_taken_out_again() {
    let (world, _) = world().await;
    let mut server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;

    let before = ok(&server, &alex, "GET", "/domains", None).await;
    assert_eq!(before["server"], "home.example.com");
    assert_eq!(before["domains"], json!([]));
    let (status, _) = server
        .api(&alex, "POST", "/domains", Some(json!({ "name": "sam@x" })))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let name = json!({ "name": " Example.com " });
    let added = ok(&server, &alex, "POST", "/domains", Some(name.clone())).await;
    assert_eq!(
        added,
        json!({
            "name": "example.com", "on": false, "main": false,
            "last_sent_at": null, "waiting": 0, "relay": null,
        })
    );
    let (status, _) = server.api(&alex, "POST", "/domains", Some(name)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Nothing changed yet, and it says what would.
    let path = "/domains/example.com";
    let opened = ok(&server, &alex, "GET", path, None).await;
    assert_eq!(opened["managed"], true);
    assert_eq!(
        opened["mail_at"],
        json!({ "service": "Google", "server": GMAIL })
    );
    let needs = |opened: &Value| -> Vec<(String, String, bool)> {
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        opened["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|one| {
                (
                    text(&one["name"]),
                    text(&one["needs"]),
                    one["seen"].as_bool().unwrap(),
                )
            })
            .collect()
    };
    let key = opened["records"][1]["name"].as_str().unwrap().to_owned();
    assert!(key.starts_with("acc") && key.ends_with("._domainkey.example.com"));
    let policy = "_dmarc.example.com";
    assert_eq!(
        needs(&opened),
        [
            ("example.com".into(), "change".into(), false),
            (key.clone(), "new".into(), false),
            (policy.into(), "new".into(), false),
        ]
    );
    let people = ok(
        &server,
        &alex,
        "GET",
        "/domains/example.com/addresses",
        None,
    )
    .await;
    let addresses = "/domains/example.com/addresses";
    let (status, _) = server
        .api(&alex, "PUT", addresses, Some(people.clone()))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(server.read_people(&sam).await["outside"], false);

    // Other servers see the change a little later.
    world.fall_behind();
    let change = "/domains/example.com/records";
    let changed = ok(&server, &alex, "POST", change, None).await;
    assert_eq!(
        needs(&changed),
        [
            ("example.com".into(), "nothing".into(), false),
            (key.clone(), "nothing".into(), false),
            (policy.into(), "nothing".into(), false),
        ]
    );
    world.catch_up();
    let opened = ok(&server, &alex, "GET", path, None).await;
    assert!(needs(&opened).iter().all(|(_, _, seen)| *seen));
    assert_eq!(
        world.texts_at("example.com"),
        [
            "check=1",
            "v=spf1 a:mail.home.example.com include:_spf.google.com ~all"
        ]
    );
    assert!(world.texts_at(&key)[0].starts_with("v=DKIM1; k=rsa; p=MIIBIjANBgkq"));
    assert_eq!(world.texts_at(policy), ["v=DMARC1; p=none"]);

    // Everyone gets an address, which their messages come from.
    let names = |people: &Value| -> Vec<(String, String)> {
        people["people"]
            .as_array()
            .unwrap()
            .iter()
            .map(|one| {
                let text = |key: &str| one[key].as_str().unwrap().to_owned();
                (text("display_name"), text("name"))
            })
            .collect()
    };
    assert_eq!(
        names(&people),
        [("alex".into(), "alex".into()), ("sam".into(), "sam".into())]
    );
    ok(&server, &alex, "PUT", addresses, Some(people)).await;
    let directory = server.read_people(&sam).await;
    assert_eq!(directory["outside"], true);
    assert_eq!(directory["people"][1]["address"], "sam@example.com");
    assert_eq!(
        directory["people"][1]["all"],
        json!(["sam@example.com", "sam@home.example.com"])
    );
    let all = ok(&server, &alex, "GET", "/domains", None).await;
    assert_eq!(all["domains"][0]["on"], true);
    assert_eq!(all["domains"][0]["main"], true);

    // It's still there after a restart, with its address record.
    server.restart().await;
    assert_eq!(
        server.read_people(&sam).await["people"][1]["address"],
        "sam@example.com"
    );

    let changes: Vec<String> = server
        .services
        .events
        .admin_log(None, 50)
        .await
        .unwrap()
        .into_iter()
        .filter(|event| event.action == Action::MailChanged)
        .map(|event| event.details["change"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(changes, ["addresses", "records", "added"]);

    let removed = ok(&server, &alex, "DELETE", path, None).await;
    assert_eq!(removed, json!({ "records_left": false }));
    assert_eq!(
        world.texts_at("example.com"),
        ["check=1", "v=spf1 include:_spf.google.com ~all"]
    );
    assert!(world.texts_at(&key).is_empty());
    assert!(world.texts_at(policy).is_empty());
    assert_eq!(
        server.read_people(&sam).await["people"][1]["address"],
        "sam@home.example.com"
    );
}

#[tokio::test]
async fn a_domain_elsewhere_is_set_up_by_hand() {
    let (world, _) = world().await;
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    let name = json!({ "name": "other.example" });
    ok(&server, &alex, "POST", "/domains", Some(name)).await;
    let path = "/domains/other.example";
    let opened = ok(&server, &alex, "GET", path, None).await;
    assert_eq!(opened["managed"], false);
    assert_eq!(opened["mail_at"], Value::Null);
    let (status, _) = server
        .api(&alex, "POST", "/domains/other.example/records", None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    for record in opened["records"].as_array().unwrap() {
        world.set_texts(
            record["name"].as_str().unwrap(),
            &[record["value"].as_str().unwrap()],
        );
    }
    let opened = ok(&server, &alex, "GET", path, None).await;
    for record in opened["records"].as_array().unwrap() {
        assert_eq!(
            (&record["seen"], &record["needs"]),
            (&json!(true), &json!("nothing"))
        );
    }
    let removed = ok(&server, &alex, "DELETE", path, None).await;
    assert_eq!(removed, json!({ "records_left": true }));
}

#[tokio::test]
async fn only_admins_set_up_domains() {
    let (world, _) = world().await;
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
    let people = json!({ "people": [] });
    for (method, path, body) in [
        ("GET", "/domains", None),
        ("POST", "/domains", Some(json!({ "name": "a.example" }))),
        ("GET", "/domains/example.com", None),
        ("DELETE", "/domains/example.com", None),
        ("POST", "/domains/example.com/records", None),
        ("GET", "/domains/example.com/addresses", None),
        ("PUT", "/domains/example.com/addresses", Some(people)),
        ("POST", "/domains/example.com/main", None),
        (
            "POST",
            "/domains/example.com/test",
            Some(json!({ "to": "a@gmail.com" })),
        ),
        ("GET", "/sending", None),
    ] {
        let (status, _) = server.api(&sam, method, path, body.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
        let (status, _, _) = server.send(None, method, path, body.as_ref()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
}

#[tokio::test]
async fn mail_reaches_other_servers_signed() {
    let (world, gmail) = world().await;
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;
    let outside = letter(&["Lee@Gmail.com"], &[], "Hi");
    let (status, answer) = send(&server, &sam, outside).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    set_up(&server, &alex).await;

    // To someone here, two people outside, and one of them as a blind copy.
    let draft = letter(
        &["alex@example.com", "Lee@gmail.com", "lee@GMAIL.com"],
        &["kim@gmail.com"],
        "Hello.<br>.<br>Bye",
    );
    let answer = sent(&server, &sam, draft).await;
    let got = gmail.took(1).await.remove(0);
    assert_eq!(got.hello, SENDER);
    assert!(got.encrypted);
    assert_eq!(got.from, "sam@example.com");
    assert_eq!(got.to, ["Lee@gmail.com", "kim@gmail.com"]);
    let text = String::from_utf8(got.message.clone()).unwrap();
    assert!(text.starts_with("DKIM-Signature: v=1;"), "{text}");
    assert!(text.contains("<sam@example.com>"), "{text}");
    assert!(!text.contains("kim@gmail.com"), "{text}");
    assert_eq!(passes(&world, &got, &got.message).await, (true, true));
    let changed = text.replace("Bye", "Buy");
    assert_eq!(
        passes(&world, &got, changed.as_bytes()).await,
        (false, true)
    );
    assert!(undelivered(&server, &sam, &answer, true).await.is_empty());
    assert_eq!(count(&server, "SELECT count(*) FROM mail_outside").await, 0);

    // The one here didn't go out, and has it too.
    let here = newest(&server, &alex, 1).await;
    assert!(here.contains("<sam@example.com>") && !here.contains("DKIM-Signature"));

    // Who was written to outside is suggested again.
    let known = server.read_people(&sam).await["known"].clone();
    let mut known: Vec<&str> = known
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["address"].as_str().unwrap())
        .collect();
    known.sort_unstable();
    assert_eq!(known, ["kim@gmail.com", "lee@gmail.com"]);
    assert_eq!(server.read_people(&alex).await["known"], json!([]));
    let all = ok(&server, &alex, "GET", "/domains", None).await;
    assert!(all["domains"][0]["last_sent_at"].is_string());
}

#[tokio::test]
async fn mail_waits_for_a_server_that_isnt_ready() {
    let (world, gmail) = world().await;
    let mut server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;
    // As many do with a server they don't know yet.
    gmail.answer_to(|to| match to {
        "lee@gmail.com" => "451 4.7.1 Try again later",
        _ => "250 OK",
    });
    let draft = letter(&["lee@gmail.com", "kim@gmail.com"], &[], "Hi");
    let answer = sent(&server, &alex, draft).await;
    assert_eq!(gmail.took(1).await[0].to, ["kim@gmail.com"]);
    let waiting = undelivered(&server, &alex, &answer, false).await;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0]["address"], "lee@gmail.com");
    assert_eq!(waiting[0]["why"], "said");
    assert_eq!(waiting[0]["said"], "451 4.7.1 Try again later");
    // Kim's copy leaves the queue a moment after Gmail has it.
    let mut all = Value::Null;
    for _ in 0..200 {
        all = ok(&server, &alex, "GET", "/domains", None).await;
        if all["domains"][0]["waiting"] == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(all["domains"][0]["waiting"], 1);

    gmail.answer_to(|_| "250 OK");
    after(&mut server, 0).await;
    assert_eq!(gmail.took(2).await[1].to, ["lee@gmail.com"]);
    undelivered(&server, &alex, &answer, true).await;
}

#[tokio::test]
async fn senders_hear_about_mail_that_never_arrives() {
    let (world, gmail) = world().await;
    let mut server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;

    // Refused for good.
    gmail.answer_to(|_| "550-5.1.1 No such user\r\n550 5.1.1 Check it");
    sent(&server, &alex, letter(&["le@gmail.com"], &[], "One")).await;
    let says = newest(&server, &alex, 1).await;
    for part in [
        "To: \"alex\" <alex@example.com>",
        "Your message to le@gmail.com wasn't delivered.",
        "550 5.1.1 No such user 5.1.1 Check it",
        "Auto-Submitted",
    ] {
        assert!(says.contains(part), "{part}: {says}");
    }
    // No such domain, and one that takes no mail.
    sent(&server, &alex, letter(&["lee@gmial.example"], &[], "Two")).await;
    assert!(
        newest(&server, &alex, 2)
            .await
            .contains("no mail server for gmial")
    );
    world.mail_goes("quiet.example", &[(0, "")]);
    sent(&server, &alex, letter(&["lee@quiet.example"], &[], "Three")).await;
    assert!(
        newest(&server, &alex, 3)
            .await
            .contains("no mail server for quiet")
    );

    // Nobody can look it up for days.
    world.fail("slow.example", true);
    let answer = sent(&server, &alex, letter(&["lee@slow.example"], &[], "Four")).await;
    let waiting = undelivered(&server, &alex, &answer, false).await;
    assert_eq!(waiting[0]["why"], "unreachable");
    after(&mut server, 2).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(count(&server, "SELECT tries FROM mail_outside").await, 2);
    after(&mut server, 3).await;
    assert!(newest(&server, &alex, 4).await.contains("for 4 days"));
    assert_eq!(count(&server, "SELECT count(*) FROM mail_outside").await, 0);
    assert!(gmail.got.lock().unwrap().is_empty());
}

#[tokio::test]
async fn tries_a_domains_servers_in_order() {
    let (world, _) = world().await;
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;
    // The first isn't there, the second turns everyone away, the third is
    // on this network, and the last has broken encryption and no SIZE.
    world.mail_goes(
        "four.example",
        &[
            (40, "d.four.example"),
            (10, "a.four.example"),
            (20, "b.four.example"),
            (30, "c.four.example"),
        ],
    );
    world.set_addresses("a.four.example", &["203.0.113.1"]);
    let refusing = Post {
        greeting: "554 go away",
        ..Post::default()
    };
    world.serve("b.four.example", "203.0.113.2", refusing).await;
    world
        .serve("c.four.example", "192.168.1.3", Post::default())
        .await;
    let plain = Post {
        tls: Tls::Broken,
        size: None,
        ..Post::default()
    };
    let last = world.serve("d.four.example", "203.0.113.4", plain).await;
    sent(&server, &alex, letter(&["lee@four.example"], &[], "Hi")).await;
    let got = last.took(1).await;
    assert!(!got[0].encrypted);
    let tried: Vec<String> = world.connections().iter().map(IpAddr::to_string).collect();
    assert_eq!(
        tried,
        ["203.0.113.1", "203.0.113.2", "203.0.113.4", "203.0.113.4"]
    );

    // One that's being meddled with gets nothing encrypted that isn't.
    let meddled = Post {
        tls: Tls::Meddled,
        ..Post::default()
    };
    let meddled = world.serve("meddled.example", "203.0.113.7", meddled).await;
    sent(&server, &alex, letter(&["lee@meddled.example"], &[], "Hi")).await;
    assert!(!meddled.took(1).await[0].encrypted);
    assert!(!meddled.went_on.load(Ordering::SeqCst));

    // One that's busy may take it later, though another turned it away.
    world.mail_goes(
        "busy.example",
        &[(1, "b.four.example"), (2, "busy.example")],
    );
    let busy = Post {
        greeting: "421 busy",
        ..Post::default()
    };
    world.serve("busy.example", "203.0.113.9", busy).await;
    let answer = sent(&server, &alex, letter(&["lee@busy.example"], &[], "Hi")).await;
    let waiting = undelivered(&server, &alex, &answer, false).await;
    assert_eq!(waiting[0]["said"], "421 busy");

    // With no server named, the domain's own address takes its mail.
    let plain = Post {
        tls: Tls::None,
        ..Post::default()
    };
    let own = world.serve("own.example", "203.0.113.5", plain).await;
    sent(&server, &alex, letter(&["lee@own.example"], &[], "Hi")).await;
    own.took(1).await;

    // A message that's too large doesn't get sent at all.
    let small = Post {
        size: Some(100),
        ..Post::default()
    };
    let small = world.serve("small.example", "203.0.113.6", small).await;
    sent(&server, &alex, letter(&["lee@small.example"], &[], "Hi")).await;
    assert!(
        newest(&server, &alex, 1)
            .await
            .contains("takes messages up to")
    );
    assert!(small.got.lock().unwrap().is_empty());
}

#[tokio::test]
async fn addresses_move_without_losing_mail() {
    let (world, _) = world().await;
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    let sam = server.sign_in(server.sam).await;
    set_up(&server, &alex).await;
    let path = "/domains/example.com/addresses";
    let give = |alex: &str, sam: &str| {
        json!({ "people": [
            { "id": server.alex, "name": alex }, { "id": server.sam, "name": sam },
        ] })
    };
    for (wrong, status) in [
        (give("al", "al"), StatusCode::CONFLICT),
        (give("postmaster", "sam"), StatusCode::BAD_REQUEST),
        (give("a b", "sam"), StatusCode::BAD_REQUEST),
        (give("", "sam"), StatusCode::BAD_REQUEST),
    ] {
        let (found, answer) = server.api(&alex, "PUT", path, Some(wrong)).await;
        assert_eq!(found, status, "{answer}");
    }
    // Sam's old address still reaches them.
    ok(&server, &alex, "PUT", path, Some(give("alex", " Sam.Lee "))).await;
    let people = server.read_people(&alex).await;
    assert_eq!(people["people"][1]["address"], "sam.lee@example.com");
    sent(&server, &alex, letter(&["sam@example.com"], &[], "One")).await;
    newest(&server, &sam, 1).await;
    // Until someone else gets it, as when two swap.
    ok(&server, &alex, "PUT", path, Some(give("sam", "alex"))).await;
    sent(&server, &sam, letter(&["sam@example.com"], &[], "Two")).await;
    newest(&server, &alex, 1).await;
    let people = server.read_people(&alex).await;
    assert_eq!(people["people"][0]["address"], "sam@example.com");
    assert_eq!(people["people"][1]["address"], "alex@example.com");
    // Mail at the server's own name goes by username, as before.
    sent(
        &server,
        &sam,
        letter(&["sam@home.example.com"], &[], "Three"),
    )
    .await;
    newest(&server, &sam, 2).await;

    // Nobody writes to an account that's off, or past it to a stranger.
    let off = person(&server.services.identity, "max", Role::User).await;
    server.read_people(&alex).await;
    server.services.identity.turn_off_member(off).await.unwrap();
    let (status, _) = send(&server, &alex, letter(&["max@example.com"], &[], "Hi")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Someone new gets a free one, though their username is taken.
    ok(&server, &alex, "PUT", path, Some(give("lee", "sam"))).await;
    let lee = person(&server.services.identity, "lee", Role::User).await;
    let lee = server.sign_in(lee).await;
    let people = server.read_people(&lee).await;
    assert_eq!(people["people"][1]["address"], "lee2@example.com");
    sent(&server, &lee, letter(&["lee@example.com"], &[], "Four")).await;
    newest(&server, &alex, 2).await;
}

#[tokio::test]
async fn says_how_this_server_looks_and_tests_sending() {
    let (world, gmail) = world().await;
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;
    let looks = ok(&server, &alex, "GET", "/sending", None).await;
    assert_eq!(
        looks,
        json!({
            "reaches": true, "address": HERE, "name": "20.provider.example",
            "points_back": true, "own": false,
        })
    );
    assert!(gmail.got.lock().unwrap().is_empty());
    world.set_name(HERE, SENDER);
    world.mail_goes("gmail.com", &[(1, "gone.example")]);
    let looks = ok(&server, &alex, "GET", "/sending", None).await;
    assert_eq!(
        (&looks["reaches"], &looks["own"]),
        (&json!(false), &json!(true))
    );

    world.mail_goes("gmail.com", &[(10, GMAIL)]);
    let test = |to: &str| Some(json!({ "to": to }));
    let path = "/domains/example.com/test";
    let answer = ok(&server, &alex, "POST", path, test("lee@gmail.com")).await;
    assert_eq!(
        answer,
        json!({ "taken": true, "service": "Google", "later": false, "relayed": false })
    );
    let got = gmail.took(1).await.remove(0);
    assert_eq!(got.from, "alex@example.com");
    assert_eq!(passes(&world, &got, &got.message).await, (true, true));
    *gmail.end.lock().unwrap() = "550 5.7.1 Blocked";
    let answer = ok(&server, &alex, "POST", path, test("lee@gmail.com")).await;
    assert_eq!(
        answer,
        json!({
            "taken": false, "service": "Google", "why": "said",
            "said": "550 5.7.1 Blocked", "later": false, "relayed": false,
        })
    );
    for wrong in ["", "lee", "sam@example.com"] {
        let (status, _) = server.api(&alex, "POST", path, test(wrong)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{wrong}");
    }
}

#[tokio::test]
async fn a_slow_server_gets_each_message_once_and_holds_nobody_up() {
    let (world, gmail) = world().await;
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;
    let slow = Post {
        slow: Duration::from_secs(2),
        ..Post::default()
    };
    let slow = world.serve("slow.example", "203.0.113.8", slow).await;
    sent(&server, &alex, letter(&["lee@slow.example"], &[], "One")).await;
    let began = Instant::now();
    for (count, text) in [(1, "Two"), (2, "Three")] {
        sent(&server, &alex, letter(&["lee@gmail.com"], &[], text)).await;
        gmail.took(count).await;
    }
    assert!(began.elapsed() < Duration::from_millis(1900));
    slow.took(1).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    slow.took(1).await;
    assert_eq!(count(&server, "SELECT count(*) FROM mail_outside").await, 0);
}

#[tokio::test]
async fn leaves_records_it_didnt_make() {
    let (world, _) = world().await;
    world.set_texts("example.com", &["v=spf1 ~all"]);
    world.set_texts("_dmarc.example.com", &["v=DMARC1; p=none"]);
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;
    assert_eq!(
        world.texts_at("example.com"),
        ["v=spf1 a:mail.home.example.com ~all"]
    );
    ok(&server, &alex, "DELETE", "/domains/example.com", None).await;
    assert_eq!(world.texts_at("example.com"), ["v=spf1 ~all"]);
    assert_eq!(world.texts_at("_dmarc.example.com"), ["v=DMARC1; p=none"]);
}

#[tokio::test]
async fn needs_a_server_name_first() {
    // The server has a name, but nothing to reach the internet with.
    let server = start().await;
    let alex = server.sign_in(server.alex).await;
    ok(
        &server,
        &alex,
        "POST",
        "/domains",
        Some(json!({ "name": "example.com" })),
    )
    .await;
    let (status, answer) = server.api(&alex, "GET", "/domains/example.com", None).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
    ok(&server, &alex, "DELETE", "/domains/example.com", None).await;

    let mut unnamed = start().await;
    unnamed.stop_mail().await;
    unnamed.services.server_address = tokio::sync::watch::channel(None).1;
    unnamed.start_mail().await;
    let alex = unnamed.sign_in(unnamed.alex).await;
    let (status, _) = unnamed
        .api(
            &alex,
            "POST",
            "/domains",
            Some(json!({ "name": "example.com" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

// Relays.

/// Checks that a stand-in relay never got a password, right or wrong.
fn never_signed_in(post: &Post) {
    assert!(post.got.lock().unwrap().is_empty());
    assert!(
        !post.heard_auth.load(Ordering::SeqCst),
        "the password went in the clear"
    );
}

const RELAY: &str = "mail.relay.example";
const RELAY_AT: &str = "203.0.113.30";

/// A relay with a certificate an authority vouches for, that asks for a
/// password.
async fn relay(world: &World) -> Arc<Post> {
    let post = Post {
        cert: Cert::Valid(RELAY.into()),
        auth: Some(("example.com", "secret")),
        ..Post::default()
    };
    world.serve(RELAY, RELAY_AT, post).await
}

fn relay_settings(password: &str, everything: bool) -> Option<Value> {
    Some(json!({
        "service": null, "host": RELAY, "port": 587, "username": "example.com",
        "password": password, "everything": everything, "spf": "include:spf.relay.example",
    }))
}

#[tokio::test]
async fn a_relay_takes_what_a_server_turns_away() {
    let (world, gmail) = world().await;
    let relay = relay(&world).await;
    // One that can't show it's who it says gets no password, and nor does
    // one without encryption.
    let pretender = world
        .serve("bad.relay.example", "203.0.113.31", Post::default())
        .await;
    let plain = Post {
        tls: Tls::None,
        auth: Some(("example.com", "secret")),
        ..Post::default()
    };
    let plain = world
        .serve("plain.relay.example", "203.0.113.32", plain)
        .await;
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;
    let path = "/domains/example.com/relay";
    let empty = ok(&server, &alex, "GET", path, None).await;
    assert_eq!(empty["relay"], Value::Null);
    assert_eq!(empty["services"][0]["name"], "SMTP2GO");

    let (status, answer) = server
        .api(&alex, "PUT", path, relay_settings("wrong", false))
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .contains("username and password")
    );
    let mut pretending = relay_settings("secret", false).unwrap();
    pretending["host"] = json!("bad.relay.example");
    let (status, answer) = server.api(&alex, "PUT", path, Some(pretending)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(
        answer["error"].as_str().unwrap().contains("isn't valid"),
        "{answer}"
    );
    assert!(pretender.got.lock().unwrap().is_empty());
    let mut unencrypted = relay_settings("secret", false).unwrap();
    unencrypted["host"] = json!("plain.relay.example");
    let (status, answer) = server.api(&alex, "PUT", path, Some(unencrypted)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(
        answer["error"].as_str().unwrap().contains("doesn't offer"),
        "{answer}"
    );
    never_signed_in(&plain);
    let saved = ok(&server, &alex, "PUT", path, relay_settings("secret", false)).await;
    assert_eq!(saved["relay"]["name"], RELAY);
    assert_eq!(saved["relay"].get("password"), None);

    // Its SPF term goes in beside this server.
    ok(&server, &alex, "POST", "/domains/example.com/records", None).await;
    let spf = world.texts_at("example.com")[1].clone();
    assert_eq!(
        spf,
        "v=spf1 include:spf.relay.example a:mail.home.example.com include:_spf.google.com ~all"
    );

    gmail.answer_to(|to| match to {
        "lee@gmail.com" => "550 5.7.1 [198.51.100.20] Client host blocked using Spamhaus",
        "nobody@gmail.com" => "550 5.1.1 The email account does not exist",
        _ => "250 OK",
    });
    let to = ["lee@gmail.com", "nobody@gmail.com", "kim@gmail.com"];
    let first = sent(&server, &alex, letter(&to, &[], "Hello")).await;
    let got = relay.took(1).await.remove(0);
    // Only the address Gmail turned away went through the relay.
    assert_eq!(got.to, ["lee@gmail.com"]);
    assert!(got.encrypted);
    assert_eq!(
        got.signed_in,
        Some(("example.com".to_owned(), "secret".to_owned()))
    );
    assert!(passes(&world, &got, &got.message).await.0);
    assert_eq!(gmail.took(1).await[0].to, ["kim@gmail.com"]);
    let routes = ok(&server, &alex, "GET", path, None).await["routes"].clone();
    assert_eq!(routes[0]["destination"], "gmail.com");
    assert!(routes[0]["said"].as_str().unwrap().contains("Spamhaus"));
    // The address that doesn't exist came back as a message, not through
    // the relay.
    undelivered(&server, &alex, &first, true).await;
    assert!(newest(&server, &alex, 1).await.contains("nobody@gmail.com"));

    // Gmail's mail goes through the relay for now, without trying Gmail.
    let reached = world.connections().len();
    sent(&server, &alex, letter(&["kim@gmail.com"], &[], "Again")).await;
    assert_eq!(relay.took(2).await[1].to, ["kim@gmail.com"]);
    let gmail_at: IpAddr = GMAIL_AT.parse().unwrap();
    assert!(!world.connections()[reached..].contains(&gmail_at));

    // Taking the relay away goes back to Gmail, and its term comes out.
    let route = format!("{path}/routes/gmail.com");
    ok(&server, &alex, "DELETE", &route, None).await;
    ok(&server, &alex, "DELETE", path, None).await;
    ok(&server, &alex, "POST", "/domains/example.com/records", None).await;
    assert_eq!(
        world.texts_at("example.com")[1],
        "v=spf1 a:mail.home.example.com include:_spf.google.com ~all"
    );
    let changes: Vec<String> = server
        .services
        .events
        .admin_log(None, 50)
        .await
        .unwrap()
        .into_iter()
        .filter(|event| event.action == Action::MailChanged)
        .map(|event| event.details["change"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(changes[..3], ["records", "relay_removed", "records"]);
    assert!(changes.contains(&"relay".to_owned()));
}

#[tokio::test]
async fn mail_waits_while_the_relay_refuses_the_password() {
    let (world, gmail) = world().await;
    let relay = relay(&world).await;
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;
    let path = "/domains/example.com/relay";
    ok(&server, &alex, "PUT", path, relay_settings("secret", true)).await;
    // For everything, so Gmail never hears from this server.
    sent(&server, &alex, letter(&["lee@gmail.com"], &[], "One")).await;
    assert_eq!(relay.took(1).await[0].to, ["lee@gmail.com"]);
    assert!(gmail.got.lock().unwrap().is_empty());

    // Someone changed the password at the relay.
    server
        .services
        .db
        .write(|tx| tx.execute("UPDATE mail_relays SET password = 'old'", []))
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap();
    let second = sent(&server, &alex, letter(&["lee@gmail.com"], &[], "Two")).await;
    let waiting = undelivered(&server, &alex, &second, false).await;
    assert_eq!(waiting[0]["why"], "relay");
    let domains = ok(&server, &alex, "GET", "/domains", None).await;
    let problem = domains["domains"][0]["relay"]["problem"].as_str().unwrap();
    assert!(problem.contains("username and password"), "{problem}");
    // Leaving the password out keeps the one there is, which still fails.
    let mut same = relay_settings("", true).unwrap();
    same["password"] = Value::Null;
    let (status, _) = server.api(&alex, "PUT", path, Some(same)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    ok(&server, &alex, "PUT", path, relay_settings("secret", true)).await;
    let mut server = server;
    after(&mut server, 0).await;
    undelivered(&server, &alex, &second, true).await;
    assert_eq!(relay.took(2).await.len(), 2);
    let domains = ok(&server, &alex, "GET", "/domains", None).await;
    assert_eq!(domains["domains"][0]["relay"]["problem"], Value::Null);
}

// Domains that ask for checked encryption.

const POLICY_AT: &str = "https://mta-sts.strict.example/.well-known/mta-sts.txt";

fn policy(mode: &str, servers: &[&str]) -> String {
    let mx: String = servers
        .iter()
        .map(|host| format!("mx: {host}\r\n"))
        .collect();
    format!("version: STSv1\r\nmode: {mode}\r\n{mx}max_age: 86400\r\n")
}

#[tokio::test]
async fn keeps_to_a_domains_mta_sts_policy() {
    let (world, _) = world().await;
    world.mail_goes(
        "strict.example",
        &[(10, "mx1.strict.example"), (20, "mx2.strict.example")],
    );
    // The first has a certificate nobody vouches for, as many do.
    let first = world
        .serve("mx1.strict.example", "203.0.113.40", Post::default())
        .await;
    let second = Post {
        cert: Cert::Valid("mx2.strict.example".into()),
        ..Post::default()
    };
    let second = world
        .serve("mx2.strict.example", "203.0.113.41", second)
        .await;
    world.set_texts("_mta-sts.strict.example", &["v=STSv1; id=1"]);
    let both = policy("enforce", &["mx1.strict.example", "*.strict.example"]);
    world.put_policy(POLICY_AT, Some("text/plain; charset=utf-8"), &both);
    let mut server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;

    let to = ["kim@strict.example"];
    let message = sent(&server, &alex, letter(&to, &[], "One")).await;
    undelivered(&server, &alex, &message, true).await;
    assert!(second.took(1).await[0].encrypted);
    assert!(first.got.lock().unwrap().is_empty());
    assert_eq!(world.fetched(), [POLICY_AT]);

    // Now only the first counts, whose certificate doesn't pass, so mail
    // waits rather than go where the policy doesn't say.
    world.set_texts("_mta-sts.strict.example", &["v=STSv1; id=2"]);
    world.put_policy(
        POLICY_AT,
        Some("text/plain"),
        &policy("enforce", &["mx1.strict.example"]),
    );
    let reached = world.connections().len();
    let waiting = sent(&server, &alex, letter(&to, &[], "Two")).await;
    assert_eq!(
        undelivered(&server, &alex, &waiting, false).await[0]["why"],
        "insecure"
    );
    let second_at: IpAddr = "203.0.113.41".parse().unwrap();
    assert!(!world.connections()[reached..].contains(&second_at));
    assert!(first.got.lock().unwrap().is_empty());

    // Someone in between hides the policy's record. The one that's kept
    // still counts, and isn't fetched again.
    world.set_texts("_mta-sts.strict.example", &[]);
    world.put_policy(POLICY_AT, Some("text/plain"), &policy("none", &[]));
    tried(&server, 1).await;
    after(&mut server, 0).await;
    tried(&server, 2).await;
    assert_eq!(
        undelivered(&server, &alex, &waiting, false).await[0]["why"],
        "insecure"
    );
    assert_eq!(world.fetched().len(), 2);

    // The domain only wants to hear what fails: mail goes as usual.
    world.set_texts("_mta-sts.strict.example", &["v=STSv1; id=3"]);
    world.put_policy(
        POLICY_AT,
        Some("text/plain"),
        &policy("testing", &["mx1.strict.example"]),
    );
    after(&mut server, 0).await;
    undelivered(&server, &alex, &waiting, true).await;
    assert_eq!(first.took(1).await[0].to, to);

    // After four days, the sender hears why.
    world.set_texts("_mta-sts.strict.example", &["v=STSv1; id=4"]);
    world.put_policy(
        POLICY_AT,
        Some("text/plain"),
        &policy("enforce", &["mx1.strict.example"]),
    );
    let late = sent(&server, &alex, letter(&to, &[], "Three")).await;
    undelivered(&server, &alex, &late, false).await;
    after(&mut server, 5).await;
    undelivered(&server, &alex, &late, true).await;
    let returned = newest(&server, &alex, 1).await;
    assert!(returned.contains("only over encryption"), "{returned}");

    // A policy that isn't plain text is no policy, where none was kept. A
    // kept one still counts until it runs out.
    world.set_texts("_mta-sts.strict.example", &["v=STSv1; id=5"]);
    world.put_policy(
        POLICY_AT,
        Some("text/html"),
        &policy("enforce", &["none.example"]),
    );
    let kept = sent(&server, &alex, letter(&to, &[], "Four")).await;
    assert_eq!(
        undelivered(&server, &alex, &kept, false).await[0]["why"],
        "insecure"
    );
    world.mail_goes("loose.example", &[(10, "mx1.strict.example")]);
    world.set_texts("_mta-sts.loose.example", &["v=STSv1; id=1"]);
    world.put_policy(
        "https://mta-sts.loose.example/.well-known/mta-sts.txt",
        Some("text/html"),
        &policy("enforce", &["none.example"]),
    );
    sent(&server, &alex, letter(&["kim@loose.example"], &[], "Five")).await;
    assert_eq!(first.took(2).await[1].to, ["kim@loose.example"]);
}

/// A TLSA record naming `post`'s certificate's key by its SHA-256 (3 1 1).
fn names_key(post: &Post) -> Tlsa {
    let (chain, _) = post.chain();
    let (_, parsed) = x509_parser::parse_x509_certificate(&chain[0]).unwrap();
    let key = parsed.tbs_certificate.subject_pki.raw;
    Tlsa {
        usage: 3,
        selector: 1,
        matching: 1,
        data: ring::digest::digest(&ring::digest::SHA256, key)
            .as_ref()
            .to_vec(),
    }
}

#[tokio::test]
async fn keeps_to_signed_tlsa_records() {
    let (world, _) = world().await;
    world.mail_goes("signed.example", &[(10, "mx.signed.example")]);
    // DANE names a certificate nobody else vouches for, which is enough.
    let signed = world
        .serve("mx.signed.example", "203.0.113.50", Post::default())
        .await;
    world.set_dane(
        "mx.signed.example",
        Ok(Dane::Records(vec![names_key(&signed)])),
    );
    // A policy that says otherwise counts for less than signed records.
    world.set_texts("_mta-sts.signed.example", &["v=STSv1; id=1"]);
    world.put_policy(
        "https://mta-sts.signed.example/.well-known/mta-sts.txt",
        Some("text/plain"),
        &policy("enforce", &["nothing.example"]),
    );
    let mut server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;
    let to = ["kim@signed.example"];
    let message = sent(&server, &alex, letter(&to, &[], "One")).await;
    undelivered(&server, &alex, &message, true).await;
    assert!(signed.took(1).await[0].encrypted);

    // A certificate the records don't name, a lookup whose signature didn't
    // check out, and a server without encryption all keep mail waiting.
    let other = Post {
        cert: Cert::Valid("mx.signed.example".into()),
        ..Post::default()
    };
    world.set_dane(
        "mx.signed.example",
        Ok(Dane::Records(vec![names_key(&other)])),
    );
    let waiting = sent(&server, &alex, letter(&to, &[], "Two")).await;
    assert_eq!(
        undelivered(&server, &alex, &waiting, false).await[0]["why"],
        "insecure"
    );
    tried(&server, 1).await;
    world.set_dane(
        "mx.signed.example",
        Err(LookupError::Failed("bogus".into())),
    );
    after(&mut server, 0).await;
    tried(&server, 2).await;
    assert_eq!(
        undelivered(&server, &alex, &waiting, false).await[0]["why"],
        "insecure"
    );
    world.mail_goes("plain.example", &[(10, "mx.plain.example")]);
    let plain = Post {
        tls: Tls::None,
        ..Post::default()
    };
    let plain = world.serve("mx.plain.example", "203.0.113.51", plain).await;
    world.set_dane(
        "mx.plain.example",
        Ok(Dane::Records(vec![names_key(&signed)])),
    );
    let unencrypted = sent(&server, &alex, letter(&["kim@plain.example"], &[], "Three")).await;
    assert_eq!(
        undelivered(&server, &alex, &unencrypted, false).await[0]["why"],
        "insecure"
    );
    assert!(plain.got.lock().unwrap().is_empty());
    // Records SMTP can't use still mean the server has encryption, of any
    // kind.
    let pkix = Tlsa {
        usage: 1,
        ..names_key(&signed)
    };
    world.set_dane("mx.signed.example", Ok(Dane::Records(vec![pkix.clone()])));
    world.set_dane("mx.plain.example", Ok(Dane::Records(vec![pkix])));
    after(&mut server, 0).await;
    undelivered(&server, &alex, &waiting, true).await;
    assert_eq!(signed.took(2).await.len(), 2);
    tried(&server, 2).await;
    assert_eq!(
        undelivered(&server, &alex, &unencrypted, false).await[0]["why"],
        "insecure"
    );
    assert!(plain.got.lock().unwrap().is_empty());
}

#[tokio::test]
async fn trusts_the_authority_signed_records_name() {
    let (world, _) = world().await;
    world.mail_goes("ta.example", &[(10, "mx.ta.example")]);
    world.mail_goes("misnamed.example", &[(10, "mx.misnamed.example")]);
    let named = Post {
        cert: Cert::Valid("mx.ta.example".into()),
        ..Post::default()
    };
    let named = world.serve("mx.ta.example", "203.0.113.60", named).await;
    // Signed by the same authority, for another name.
    let misnamed = Post {
        cert: Cert::Valid("mx.ta.example".into()),
        ..Post::default()
    };
    let misnamed = world
        .serve("mx.misnamed.example", "203.0.113.61", misnamed)
        .await;
    let authority = Tlsa {
        usage: 2,
        selector: 0,
        matching: 1,
        data: ring::digest::digest(&ring::digest::SHA256, &authority().der)
            .as_ref()
            .to_vec(),
    };
    world.set_dane("mx.ta.example", Ok(Dane::Records(vec![authority.clone()])));
    world.set_dane("mx.misnamed.example", Ok(Dane::Records(vec![authority])));
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;
    let good = sent(&server, &alex, letter(&["kim@ta.example"], &[], "One")).await;
    undelivered(&server, &alex, &good, true).await;
    assert!(named.took(1).await[0].encrypted);
    let bad = sent(
        &server,
        &alex,
        letter(&["kim@misnamed.example"], &[], "Two"),
    )
    .await;
    assert_eq!(
        undelivered(&server, &alex, &bad, false).await[0]["why"],
        "insecure"
    );
    assert!(misnamed.got.lock().unwrap().is_empty());
}
