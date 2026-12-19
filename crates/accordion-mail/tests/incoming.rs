//! Mail from other servers: the receiver in the sandbox, the checks of
//! where mail comes from, and having a domain's mail come here.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use base64ct::{Base64, Encoding};
use common::world::{HERE, Post, World};
use common::{Server, start_in};
use mail_auth::crypto::Ed25519Key;
use mail_auth::dkim::DkimSigner;
use mail_auth::headers::HeaderWriter;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const SENDER: &str = "mail.home.example.com";
/// Where example.org's mail server is.
const ORG: &str = "203.0.113.5";
/// Somewhere example.org's mail doesn't come from.
const STRANGER: &str = "192.0.2.66";

/// A world where example.org signs its mail, says which server sends it,
/// and asks for mail that fails both to be refused.
struct Org {
    pkcs8: Vec<u8>,
}

impl Org {
    fn new(world: &World) -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap()
            .as_ref()
            .to_vec();
        let key = Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
        let public = Base64::encode_string(key.public_key().as_ref());
        world.set_texts(
            "sel._domainkey.example.org",
            &[&format!("v=DKIM1; k=ed25519; p={public}")],
        );
        world.set_texts("example.org", &[&format!("v=spf1 ip4:{ORG} -all")]);
        world.set_texts("_dmarc.example.org", &["v=DMARC1; p=reject"]);
        Self { pkcs8 }
    }

    fn signed(&self, message: &str) -> String {
        let key = Ed25519Key::from_pkcs8_der(&self.pkcs8).unwrap();
        let signature = DkimSigner::from_key(key)
            .domain("example.org")
            .selector("sel")
            .headers(["From", "To", "Subject", "Date", "Message-ID"])
            .sign(message.as_bytes())
            .unwrap();
        format!("{}{message}", signature.to_header())
    }
}

fn message(from: &str, to: &str, subject: &str) -> String {
    format!(
        "From: Lee <{from}>\r\nTo: {to}\r\nSubject: {subject}\r\n\
         Date: Mon, 14 Dec 2026 10:00:00 +0800\r\nMessage-ID: <{subject}@example.org>\r\n\
         \r\nHello from outside.\r\n"
    )
}

async fn ok(server: &Server, bearer: &str, method: &str, path: &str, body: Option<Value>) -> Value {
    let (status, answer) = server.api(bearer, method, path, body).await;
    assert!(status.is_success(), "{method} {path}: {status} {answer}");
    answer
}

/// A world with `example.com`, whose mail is at Google, and a server
/// that has it, with everyone's addresses there.
async fn set_up() -> (Arc<World>, Server, String, Org) {
    let world = World::new();
    world.manage("example.com");
    world.set_texts("example.com", &["v=spf1 include:_spf.google.com ~all"]);
    world.set_addresses(SENDER, &[HERE]);
    world.mail_goes("example.com", &[(1, "aspmx.l.google.com")]);
    let org = Org::new(&world);
    let server = start_in(&world).await;
    let bearer = server.sign_in(server.alex).await;
    assert!(!world.listening(), "nothing to listen for yet");
    ok(
        &server,
        &bearer,
        "POST",
        "/domains",
        Some(json!({ "name": "example.com" })),
    )
    .await;
    assert!(world.listening());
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
    (world, server, bearer, org)
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Another mail server's side of a connection.
struct Client {
    talk: BufReader<Box<dyn Stream>>,
}

impl Client {
    async fn connect(world: &World, from: &str) -> Self {
        let stream = world.arrive(from).await;
        let mut client = Self {
            talk: BufReader::new(Box::new(stream)),
        };
        assert!(client.reply().await.starts_with("220 "));
        client
    }

    /// The next reply, all its lines.
    async fn reply(&mut self) -> String {
        let mut whole = String::new();
        loop {
            let mut line = String::new();
            let read =
                tokio::time::timeout(Duration::from_secs(20), self.talk.read_line(&mut line))
                    .await
                    .expect("an answer")
                    .unwrap();
            if read == 0 {
                return whole;
            }
            whole.push_str(&line);
            if line.as_bytes().get(3) != Some(&b'-') {
                return whole;
            }
        }
    }

    async fn say(&mut self, line: &str) -> String {
        self.talk
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
        self.talk.flush().await.unwrap();
        self.reply().await
    }

    async fn encrypt(mut self) -> Self {
        assert!(self.say("STARTTLS").await.starts_with("220 "));
        let config = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Anyone))
            .with_no_client_auth();
        let stream = TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from("mail.home.example.com").unwrap(),
                self.talk.into_inner(),
            )
            .await
            .unwrap();
        Self {
            talk: BufReader::new(Box::new(stream)),
        }
    }

    /// Sends a whole message, and returns what the server said at its end.
    async fn send(&mut self, from: &str, to: &[&str], message: &str) -> Vec<String> {
        let mut said = vec![self.say(&format!("MAIL FROM:<{from}>")).await];
        for to in to {
            said.push(self.say(&format!("RCPT TO:<{to}>")).await);
        }
        let data = self.say("DATA").await;
        if !data.starts_with("354") {
            said.push(data);
            return said;
        }
        let mut body = String::new();
        for line in message.split_inclusive("\r\n") {
            if line.starts_with('.') {
                body.push('.');
            }
            body.push_str(line);
        }
        body.push_str(".\r\n");
        self.talk.write_all(body.as_bytes()).await.unwrap();
        self.talk.flush().await.unwrap();
        said.push(self.reply().await);
        said
    }
}

/// Trusts any certificate, as mail servers do.
#[derive(Debug)]
struct Anyone;

impl ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The conversations in a list, once there are `count`.
async fn listed(server: &Server, bearer: &str, list: &str, count: usize) -> Vec<Value> {
    for _ in 0..200 {
        let found = ok(
            server,
            bearer,
            "GET",
            &format!("/conversations?in={list}"),
            None,
        )
        .await;
        let found = found["conversations"].as_array().unwrap().clone();
        if found.len() == count && found.iter().all(|one| one["preview"] != "") {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{list} never had {count}");
}

/// A conversation's last message, as its list opens it, and its original.
async fn opened(server: &Server, bearer: &str, list: &str, row: &Value) -> (Value, String) {
    let path = format!("/conversations/{}?in={list}", row["id"].as_str().unwrap());
    let opened = ok(server, bearer, "GET", &path, None).await;
    let last = opened["messages"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let path = format!("/messages/{}/original", last["id"].as_str().unwrap());
    let (_, _, bytes) = server.send(Some(bearer), "GET", &path, None).await;
    (last, String::from_utf8(bytes).unwrap())
}

#[tokio::test]
async fn takes_signed_mail_for_people_here_over_encryption() {
    let (world, server, _, org) = set_up().await;
    let sam = server.sign_in(server.sam).await;
    let mut client = Client::connect(&world, ORG).await;
    let hello = client.say("EHLO mx.example.org").await;
    assert!(hello.contains("STARTTLS"), "{hello}");
    assert!(hello.contains("SIZE 52428800"), "{hello}");
    let mut client = client.encrypt().await;
    let hello = client.say("EHLO mx.example.org").await;
    assert!(!hello.contains("STARTTLS"), "{hello}");

    let letter = org.signed(&message("lee@example.org", "sam@example.com", "Hello"));
    let said = client
        .send(
            "lee@example.org",
            &["sam@example.com", "nobody@elsewhere.example"],
            &letter,
        )
        .await;
    assert!(said[1].starts_with("250 "), "{said:?}");
    assert!(said[2].starts_with("550 5.7.1"), "no relaying: {said:?}");
    assert!(said[3].starts_with("250 "), "{said:?}");
    assert!(client.say("QUIT").await.starts_with("221"));

    let rows = listed(&server, &sam, "inbox", 1).await;
    let (shown, original) = opened(&server, &sam, "inbox", &rows[0]).await;
    assert_eq!(shown["failed_checks"], false);
    assert!(
        original.starts_with("Received: from mx.example.org ([203.0.113.5])"),
        "{original}"
    );
    assert!(original.contains("with ESMTPS (TLSv1.3)"), "{original}");
    assert!(original.contains("dkim=pass"), "{original}");
    assert!(original.contains("spf=pass"), "{original}");
    assert!(original.contains("dmarc=pass"), "{original}");
    assert!(original.ends_with(&letter), "kept as it came");
    assert!(
        original.split("\r\n").all(|line| !line.contains('\n')),
        "every line the server adds ends in CRLF: {original:?}"
    );
}

#[tokio::test]
async fn mail_that_fails_the_checks_goes_to_spam_with_a_warning() {
    let (world, server, _, _) = set_up().await;
    let sam = server.sign_in(server.sam).await;
    let mut client = Client::connect(&world, STRANGER).await;
    client.say("EHLO pretender.example").await;
    let said = client
        .send(
            "lee@example.org",
            &["sam@example.com"],
            &message("lee@example.org", "sam@example.com", "Urgent"),
        )
        .await;
    assert!(said.last().unwrap().starts_with("250 "), "{said:?}");

    let rows = listed(&server, &sam, "spam", 1).await;
    let (shown, original) = opened(&server, &sam, "spam", &rows[0]).await;
    assert_eq!(shown["failed_checks"], true);
    assert!(original.contains("dmarc=fail"), "{original}");
    assert!(listed(&server, &sam, "inbox", 0).await.is_empty());

    // Not spam puts it in the Inbox.
    let change = json!({ "in": "spam", "conversations": [rows[0]["id"]], "change": "restore" });
    ok(&server, &sam, "POST", "/changes", Some(change)).await;
    listed(&server, &sam, "inbox", 1).await;
}

#[tokio::test]
async fn mail_pretending_to_be_from_here_is_refused() {
    let (world, server, _, _) = set_up().await;
    let mut client = Client::connect(&world, STRANGER).await;
    client.say("EHLO pretender.example").await;
    let said = client
        .send(
            "alex@example.com",
            &["sam@example.com"],
            &message("alex@example.com", "sam@example.com", "Pay this"),
        )
        .await;
    assert!(said.last().unwrap().starts_with("550 5.7.1"), "{said:?}");
    let sam = server.sign_in(server.sam).await;
    assert!(listed(&server, &sam, "spam", 0).await.is_empty());
}

#[tokio::test]
async fn a_message_sent_again_is_kept_once() {
    let (world, server, _, org) = set_up().await;
    let sam = server.sign_in(server.sam).await;
    let letter = org.signed(&message("lee@example.org", "sam@example.com", "Twice"));
    for _ in 0..2 {
        let mut client = Client::connect(&world, ORG).await;
        client.say("EHLO mx.example.org").await;
        let said = client
            .send("lee@example.org", &["sam@example.com"], &letter)
            .await;
        assert!(said.last().unwrap().starts_with("250 "), "{said:?}");
    }
    listed(&server, &sam, "inbox", 1).await;
    let count: i64 = server
        .services
        .db
        .read(|conn| conn.query_row("SELECT count(*) FROM mail_arrivals", [], |row| row.get(0)))
        .await
        .map_err(|err: accordion_core::db::rusqlite::Error| err)
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn postmaster_reaches_the_owner_and_nobody_else_is_made_up() {
    let (world, server, bearer, org) = set_up().await;
    let mut client = Client::connect(&world, ORG).await;
    client.say("EHLO mx.example.org").await;
    // Mail for example.com still goes to Google, so someone there may have
    // an address this server doesn't know.
    let said = client
        .send(
            "lee@example.org",
            &["postmaster@example.com", "jo@example.com"],
            &org.signed(&message("lee@example.org", "postmaster@example.com", "Hi")),
        )
        .await;
    assert!(said[1].starts_with("250 "), "{said:?}");
    assert!(said[2].starts_with("550 5.7.1"), "{said:?}");
    listed(&server, &bearer, "inbox", 1).await;

    // Once its mail comes here, an address nobody has is nobody's.
    ok(
        &server,
        &bearer,
        "POST",
        "/domains/example.com/receiving",
        None,
    )
    .await;
    let said = client.say("MAIL FROM:<lee@example.org>").await;
    assert!(said.starts_with("250"));
    let said = client.say("RCPT TO:<jo@example.com>").await;
    assert!(said.starts_with("550 5.1.1"), "{said}");
}

#[tokio::test]
async fn aliases_groups_and_catch_alls_take_mail_from_outside() {
    let (world, server, alex, org) = set_up().await;
    ok(
        &server,
        &alex,
        "POST",
        "/domains/example.com/receiving",
        None,
    )
    .await;
    let sam = server.sign_in(server.sam).await;
    let kim = common::person(
        &server.services.identity,
        "kim",
        accordion_types::Role::User,
    )
    .await;
    let kim_bearer = server.sign_in(kim).await;
    ok(
        &server,
        &sam,
        "POST",
        "/aliases",
        Some(json!({ "address": "sam.lee@example.com" })),
    )
    .await;
    let family = server
        .services
        .identity
        .make_group("Family", &[server.alex, server.sam, kim])
        .await
        .unwrap();
    let group = json!({ "name": "family", "group": family.id });
    ok(
        &server,
        &alex,
        "POST",
        "/domains/example.com/aliases",
        Some(group),
    )
    .await;

    let mut client = Client::connect(&world, ORG).await;
    client.say("EHLO mx.example.org").await;
    let said = client.say("MAIL FROM:<lee@example.org>").await;
    assert!(said.starts_with("250"));
    let said = client.say("RCPT TO:<anyone@example.com>").await;
    assert!(said.starts_with("550 5.1.1"), "{said}");
    client.say("RSET").await;

    let catch_all = json!({ "person": server.alex });
    ok(
        &server,
        &alex,
        "PUT",
        "/domains/example.com/catch-all",
        Some(catch_all),
    )
    .await;
    // Sam is named twice and Alex twice, and each keeps one copy.
    let to = [
        "sam.lee@example.com",
        "sam+news@example.com",
        "family@example.com",
        "anyone@example.com",
    ];
    let said = client
        .send(
            "lee@example.org",
            &to,
            &org.signed(&message("lee@example.org", "family@example.com", "Hi")),
        )
        .await;
    assert!(said.iter().all(|line| line.starts_with("250")), "{said:?}");
    assert_eq!(listed(&server, &sam, "inbox", 1).await.len(), 1);
    assert_eq!(listed(&server, &alex, "inbox", 1).await.len(), 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(listed(&server, &sam, "inbox", 1).await[0]["messages"], 1);
    assert_eq!(listed(&server, &alex, "inbox", 1).await[0]["messages"], 1);
    // Kim is reached only through the group.
    assert_eq!(listed(&server, &kim_bearer, "inbox", 1).await.len(), 1);
}

#[tokio::test]
async fn rules_run_on_mail_from_outside_but_spam_is_never_forwarded() {
    let (world, server, _, org) = set_up().await;
    world.mail_goes("gmail.com", &[(10, "mx.google.com")]);
    let gmail = world
        .serve("mx.google.com", "203.0.113.25", Post::default())
        .await;
    let sam = server.sign_in(server.sam).await;
    let lee = json!({ "address": "lee@gmail.com" });
    ok(&server, &sam, "POST", "/forwards", Some(lee)).await;
    let asked = String::from_utf8_lossy(&gmail.took(1).await[0].message).into_owned();
    // On a line of its own: a signature can have nine digits in a row.
    let code = asked
        .lines()
        .map(str::trim)
        .find(|line| line.len() == 9 && line.chars().all(|c| c.is_ascii_digit()))
        .unwrap()
        .to_owned();
    let path = "/forwards/lee@gmail.com/confirm";
    ok(&server, &sam, "POST", path, Some(json!({ "code": code }))).await;
    let rule = json!({
        "name": "From example.org",
        "when": { "from": "example.org" },
        "then": { "forward": "lee@gmail.com", "not_spam": true, "label": null },
    });
    ok(&server, &sam, "POST", "/rules", Some(rule)).await;

    let mut client = Client::connect(&world, ORG).await;
    client.say("EHLO mx.example.org").await;
    let letter = org.signed(&message("lee@example.org", "sam@example.com", "Hello"));
    let said = client
        .send("lee@example.org", &["sam@example.com"], &letter)
        .await;
    assert!(said.last().unwrap().starts_with("250 "), "{said:?}");
    // From somewhere example.org's mail doesn't come from, so it fails.
    let mut client = Client::connect(&world, STRANGER).await;
    client.say("EHLO pretender.example").await;
    let fake = message("lee@example.org", "sam@example.com", "Urgent");
    let said = client
        .send("lee@example.org", &["sam@example.com"], &fake)
        .await;
    assert!(said.last().unwrap().starts_with("250 "), "{said:?}");

    listed(&server, &sam, "inbox", 1).await;
    // Never sending it to Spam doesn't take out what failed the checks.
    let spam = listed(&server, &sam, "spam", 1).await;
    assert_eq!(spam[0]["subject"], "Urgent");
    let got = gmail.took(2).await.remove(1);
    let text = String::from_utf8(got.message).unwrap();
    assert!(text.contains("Subject: Hello"), "{text}");
    assert!(text.contains("d=example.org"), "its own signature: {text}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    server.settle().await;
    assert_eq!(gmail.took(2).await.len(), 2, "spam isn't forwarded");
}

#[tokio::test]
async fn receiving_changes_the_mx_records_and_puts_them_back() {
    let (world, server, bearer, _) = set_up().await;
    let path = "/domains/example.com/receiving";
    let status = ok(&server, &bearer, "GET", path, None).await;
    assert_eq!(status["seen"], false);
    assert_eq!(status["managed"], true);
    assert_eq!(status["mail_servers"][0]["service"], "Google");
    assert_eq!(status["port"], 25);

    // The page shows the change at once, though the name servers don't
    // answer with it yet.
    world.mail_falls_behind();
    let status = ok(&server, &bearer, "POST", path, None).await;
    assert_eq!(status["seen"], true, "{status}");
    assert_eq!(
        status["mail_servers"].as_array().unwrap().len(),
        1,
        "{status}"
    );
    assert_eq!(status["mail_servers"][0]["host"], SENDER, "{status}");
    assert!(status["receiving_since"].is_string());
    let status = ok(&server, &bearer, "DELETE", path, None).await;
    assert_eq!(status["seen"], false);
    assert_eq!(status["mail_servers"][0]["host"], "aspmx.l.google.com");

    // Taking the domain out puts them back too.
    ok(&server, &bearer, "POST", path, None).await;
    ok(&server, &bearer, "DELETE", "/domains/example.com", None).await;
    let servers = ok_lookup(&world, "example.com").await;
    assert_eq!(servers, ["aspmx.l.google.com"]);
    assert!(!world.listening(), "nothing to listen for any more");
}

async fn ok_lookup(world: &World, domain: &str) -> Vec<String> {
    use accordion_module::Internet;
    world
        .mail_servers(domain)
        .await
        .unwrap()
        .into_iter()
        .map(|server| server.host)
        .collect()
}

#[tokio::test]
async fn by_hand_receiving_waits_until_the_records_say_so() {
    let world = World::new();
    world.set_addresses(SENDER, &[HERE]);
    world.mail_goes("example.net", &[(5, "mx.provider.example")]);
    let server = start_in(&world).await;
    let bearer = server.sign_in(server.alex).await;
    ok(
        &server,
        &bearer,
        "POST",
        "/domains",
        Some(json!({ "name": "example.net" })),
    )
    .await;
    let key = ok(&server, &bearer, "GET", "/domains/example.net", None).await;
    for record in key["records"].as_array().unwrap() {
        let (name, value) = (
            record["name"].as_str().unwrap(),
            record["value"].as_str().unwrap(),
        );
        world.set_texts(name, &[value]);
    }
    let path = "/domains/example.net/addresses";
    let people = ok(&server, &bearer, "GET", path, None).await;
    ok(&server, &bearer, "PUT", path, Some(people)).await;

    let path = "/domains/example.net/receiving";
    let (status, said) = server.api(&bearer, "POST", path, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{said}");
    world.mail_goes("example.net", &[(10, SENDER)]);
    let status = ok(&server, &bearer, "POST", path, None).await;
    assert_eq!(status["managed"], false);
    assert_eq!(status["seen"], true);
}

#[tokio::test]
async fn a_test_address_says_when_mail_gets_in() {
    let (world, server, bearer, org) = set_up().await;
    let test = ok(
        &server,
        &bearer,
        "POST",
        "/domains/example.com/receiving/test",
        None,
    )
    .await;
    let address = test["address"].as_str().unwrap();
    assert!(address.starts_with("test-") && address.ends_with("@mail.home.example.com"));
    let path = format!(
        "/domains/example.com/receiving/test/{}",
        test["token"].as_str().unwrap()
    );
    assert_eq!(
        ok(&server, &bearer, "GET", &path, None).await["arrived"],
        Value::Null
    );

    let mut client = Client::connect(&world, ORG).await;
    client.say("EHLO mx.example.org").await;
    let said = client
        .send(
            "lee@example.org",
            &["test-wrong@mail.home.example.com"],
            "Subject: x\r\n\r\nx\r\n",
        )
        .await;
    assert!(said[1].starts_with("550"), "{said:?}");
    // The token works only at the server's own mail name.
    let token = test["token"].as_str().unwrap();
    let said = client
        .send(
            "lee@example.org",
            &[&format!("test-{token}@example.com")],
            "Subject: x\r\n\r\nx\r\n",
        )
        .await;
    assert!(said[1].starts_with("550"), "{said:?}");
    let said = client
        .send(
            "lee@example.org",
            &[address],
            &org.signed(&message("lee@example.org", address, "Test")),
        )
        .await;
    assert!(said.last().unwrap().starts_with("250"), "{said:?}");
    let arrived = ok(&server, &bearer, "GET", &path, None).await;
    assert_eq!(arrived["arrived"]["sender"], "lee@example.org");
    assert_eq!(arrived["arrived"]["verdict"], "pass");
    assert_eq!(arrived["arrived"]["encrypted"], false);
    // Nobody's mailbox has it.
    listed(&server, &bearer, "inbox", 0).await;
}

#[tokio::test]
async fn commands_slipped_in_before_encryption_are_never_read() {
    let (world, _server, _, _) = set_up().await;
    let mut client = Client::connect(&world, ORG).await;
    client.say("EHLO mx.example.org").await;
    client
        .talk
        .write_all(b"STARTTLS\r\nRCPT TO:<sam@example.com>\r\n")
        .await
        .unwrap();
    let said = client.reply().await;
    assert!(said.starts_with("421 "), "{said}");
}

#[tokio::test]
async fn a_lone_line_feed_cant_start_another_message() {
    let (world, server, _, _) = set_up().await;
    let sam = server.sign_in(server.sam).await;
    let mut client = Client::connect(&world, STRANGER).await;
    client.say("EHLO mx.example.org").await;
    let smuggled = "From: lee@example.org\r\nSubject: One\r\n\r\nHi\n.\nMAIL FROM:<alex@example.com>\nRCPT TO:<sam@example.com>\nDATA\nFrom: alex@example.com\r\nSubject: Two\r\n";
    let said = client
        .send("lee@example.org", &["sam@example.com"], smuggled)
        .await;
    assert!(said.last().unwrap().starts_with("250"), "{said:?}");
    assert!(client.say("NOOP").await.starts_with("250"));
    // It failed the checks, so it's in Spam, and alone.
    let (_, original) = opened(
        &server,
        &sam,
        "spam",
        &listed(&server, &sam, "spam", 1).await[0],
    )
    .await;
    assert!(
        original.contains("Hi\n.\nMAIL FROM:<alex@example.com>"),
        "{original}"
    );
    assert!(listed(&server, &sam, "all", 0).await.is_empty());
}

#[tokio::test]
async fn too_many_connections_from_one_place_wait() {
    let (world, _server, _, _) = set_up().await;
    let mut open = Vec::new();
    for _ in 0..3 {
        open.push(Client::connect(&world, STRANGER).await);
    }
    let stream: TcpStream = world.arrive(STRANGER).await;
    let mut fourth = BufReader::new(stream);
    let mut line = String::new();
    fourth.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("421 "), "{line}");
    // Another place still gets in.
    Client::connect(&world, ORG).await;
}

#[tokio::test]
async fn full_storage_asks_the_other_server_to_try_later() {
    let (world, server, _, org) = set_up().await;
    let storage = &server.services.storage;
    storage.set_quota(server.sam, Some(100)).await.unwrap();
    let letter = org.signed(&message("lee@example.org", "sam@example.com", "Later"));
    let mut client = Client::connect(&world, ORG).await;
    client.say("EHLO mx.example.org").await;
    let said = client
        .send("lee@example.org", &["sam@example.com"], &letter)
        .await;
    assert!(said.last().unwrap().starts_with("452 4.2.2"), "{said:?}");

    // Once there's room, the same message comes again and stays.
    storage.set_quota(server.sam, None).await.unwrap();
    let said = client
        .send("lee@example.org", &["sam@example.com"], &letter)
        .await;
    assert!(said.last().unwrap().starts_with("250 "), "{said:?}");
    let sam = server.sign_in(server.sam).await;
    listed(&server, &sam, "inbox", 1).await;
}

/// A message from example.org with pictures from the internet.
fn newsletter(subject: &str) -> String {
    format!(
        "From: Seeds <news@example.org>\r\nTo: sam@example.com\r\nSubject: {subject}\r\n\
         Date: Mon, 14 Dec 2026 10:00:00 +0800\r\nMessage-ID: <{subject}@example.org>\r\n\
         Content-Type: text/html\r\n\r\n\
         <p><img src=\"https://cdn.example.org/seedlings.png\" alt=\"Seedlings\">\
         <img src=\"https://track.example.org/open.gif?u=sam\">\
         <img src=\"https://cdn.example.org/page.html\">Forty kinds of tomato.</p>\r\n"
    )
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

#[tokio::test]
async fn pictures_from_the_internet_come_through_the_server_when_asked() {
    let (world, server, _, org) = set_up().await;
    world.put_web("https://cdn.example.org/seedlings.png", PNG);
    world.put_web(
        "https://track.example.org/open.gif?u=sam",
        b"GIF89a\x01\0\x01\0",
    );
    world.put_web(
        "https://cdn.example.org/page.html",
        b"<script>alert(1)</script>",
    );
    let sam = server.sign_in(server.sam).await;
    let alex = server.sign_in(server.alex).await;
    let mut client = Client::connect(&world, ORG).await;
    client.say("EHLO mx.example.org").await;
    let said = client
        .send(
            "news@example.org",
            &["sam@example.com"],
            &org.signed(&newsletter("Seeds")),
        )
        .await;
    assert!(said.last().unwrap().starts_with("250 "), "{said:?}");
    let rows = listed(&server, &sam, "inbox", 1).await;
    let (shown, _) = opened(&server, &sam, "inbox", &rows[0]).await;
    assert_eq!(shown["pictures"], false);
    let id = shown["id"].as_str().unwrap().to_owned();

    // Hidden at first, and nothing fetched.
    let page = |pictures: bool| {
        let path = format!(
            "/messages/{id}/page{}",
            if pictures { "?pictures=1" } else { "" }
        );
        let (server, sam) = (&server, &sam);
        async move {
            let (status, _, bytes) = server.send(Some(sam), "GET", &path, None).await;
            assert_eq!(status, StatusCode::OK);
            String::from_utf8(bytes).unwrap()
        }
    };
    let hidden = page(false).await;
    assert!(hidden.contains("data-blocked=\"3\""), "{hidden}");
    assert!(!hidden.contains("<img"), "{hidden}");
    assert!(world.fetched().is_empty());

    // Asked for, each comes from the server by its place in the message.
    let shown_page = page(true).await;
    assert!(
        shown_page.contains("<img src=\"pictures/0\" alt=\"Seedlings\">"),
        "{shown_page}"
    );
    assert!(!shown_page.contains("example.org/"), "{shown_page}");
    let picture = |place: &str, who: &str| {
        let path = format!("/messages/{id}/pictures/{place}");
        let (server, who) = (&server, who.to_owned());
        async move { server.send(Some(&who), "GET", &path, None).await }
    };
    let (status, headers, bytes) = picture("0", &sam).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "image/png");
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert_eq!(bytes, PNG);
    assert_eq!(world.fetched(), ["https://cdn.example.org/seedlings.png"]);
    // Opened again, it's kept rather than fetched again.
    assert_eq!(picture("0", &sam).await.0, StatusCode::OK);
    assert_eq!(world.fetched().len(), 1);
    // Something that isn't a picture is never shown as one.
    assert_eq!(picture("2", &sam).await.0, StatusCode::NOT_FOUND);
    // Only the message's own addresses, and only the reader's messages.
    assert_eq!(picture("3", &sam).await.0, StatusCode::NOT_FOUND);
    assert_eq!(picture("0", &alex).await.0, StatusCode::NOT_FOUND);
    assert_eq!(world.fetched().len(), 2);

    // Always from this sender: shown without asking, until it's in Spam.
    let add = json!({ "address": "News@Example.org" });
    ok(&server, &sam, "POST", "/picture-senders", Some(add)).await;
    let senders = ok(&server, &sam, "GET", "/picture-senders", None).await;
    assert_eq!(senders, json!(["news@example.org"]));
    let (shown, _) = opened(&server, &sam, "inbox", &rows[0]).await;
    assert_eq!(shown["pictures"], true);
    let change = json!({ "in": "inbox", "conversations": [rows[0]["id"]], "change": "spam" });
    ok(&server, &sam, "POST", "/changes", Some(change)).await;
    let (shown, _) = opened(&server, &sam, "spam", &rows[0]).await;
    assert_eq!(shown["pictures"], false);
    // Someone pretending to be the sender doesn't get their pictures shown,
    // even once it's out of Spam.
    let mut client = Client::connect(&world, STRANGER).await;
    client.say("EHLO pretender.example").await;
    client
        .send(
            "news@example.org",
            &["sam@example.com"],
            &newsletter("Fake"),
        )
        .await;
    let fakes = listed(&server, &sam, "spam", 2).await;
    let fake = fakes.iter().find(|row| row["subject"] == "Fake").unwrap();
    let change = json!({ "in": "spam", "conversations": [fake["id"]], "change": "restore" });
    ok(&server, &sam, "POST", "/changes", Some(change)).await;
    let (shown, _) = opened(&server, &sam, "inbox", fake).await;
    assert_eq!(shown["failed_checks"], true);
    assert_eq!(shown["pictures"], false);
    let bad = json!({ "address": "not an address" });
    let (status, _) = server
        .api(&sam, "POST", "/picture-senders", Some(bad))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    ok(
        &server,
        &sam,
        "DELETE",
        "/picture-senders/news@example.org",
        None,
    )
    .await;
    let senders = ok(&server, &sam, "GET", "/picture-senders", None).await;
    assert_eq!(senders, json!([]));
}

/// Sends messages from example.org to Sam in one connection.
async fn send_all(world: &World, org: &Org, letters: &[String]) {
    let mut client = Client::connect(world, ORG).await;
    client.say("EHLO mx.example.org").await;
    for letter in letters {
        let said = client
            .send("lee@example.org", &["sam@example.com"], &org.signed(letter))
            .await;
        assert!(said.last().unwrap().starts_with("250 "), "{said:?}");
    }
    client.say("QUIT").await;
}

fn letter(subject: &str, text: &str) -> String {
    format!(
        "From: Lee <lee@example.org>\r\nTo: sam@example.com\r\nSubject: {subject}\r\n\
         Date: Mon, 14 Dec 2026 10:00:00 +0800\r\nMessage-ID: <{subject}@example.org>\r\n\
         \r\n{text}\r\n"
    )
}

const PILLS: &str = "Cheap pills, best price, order now and claim your discount today. \
                     Limited offer, unsubscribe never.";
const GARDEN: &str = "Shall we plant the beans on Saturday? Bring the gloves and the \
                      seedlings from the shed, and we'll have lunch after.";

/// Teaches Sam's filter: ten messages reported as spam, and twenty taken
/// out of Spam as good.
async fn train(world: &World, server: &Server, sam: &str, org: &Org) {
    let spam: Vec<String> = (0..10)
        .map(|n| letter(&format!("Offer {n}"), PILLS))
        .collect();
    let good: Vec<String> = (0..20)
        .map(|n| letter(&format!("Garden {n}"), GARDEN))
        .collect();
    send_all(world, org, &spam).await;
    let rows = listed(server, sam, "inbox", 10).await;
    let ids: Vec<&Value> = rows.iter().map(|row| &row["id"]).collect();
    let change = json!({ "in": "inbox", "conversations": ids, "change": "spam" });
    ok(server, sam, "POST", "/changes", Some(change)).await;
    // Spam alone isn't enough to act on.
    send_all(world, org, &[letter("Early offer", PILLS)]).await;
    let rows = listed(server, sam, "inbox", 1).await;
    let change = json!({ "in": "inbox", "conversations": [rows[0]["id"]], "change": "trash" });
    ok(server, sam, "POST", "/changes", Some(change)).await;
    send_all(world, org, &good).await;
    let rows = listed(server, sam, "inbox", 20).await;
    let ids: Vec<&Value> = rows.iter().map(|row| &row["id"]).collect();
    let change = json!({ "in": "inbox", "conversations": ids.clone(), "change": "spam" });
    ok(server, sam, "POST", "/changes", Some(change)).await;
    let change = json!({ "in": "spam", "conversations": ids, "change": "restore" });
    ok(server, sam, "POST", "/changes", Some(change)).await;
}

#[tokio::test]
async fn the_spam_filter_learns_from_what_people_mark() {
    let (world, server, _, org) = set_up().await;
    let sam = server.sign_in(server.sam).await;
    let filter = || async { ok(&server, &sam, "GET", "/filter", None).await };
    assert_eq!(filter().await["ready"], false);

    train(&world, &server, &sam, &org).await;
    let learned = filter().await;
    assert_eq!(
        (learned["spam"].clone(), learned["good"].clone()),
        (json!(10), json!(20))
    );
    assert_eq!(learned["ready"], true);

    // Now it moves what looks like spam, and says so, and leaves the rest.
    send_all(
        &world,
        &org,
        &[
            letter("Another offer", PILLS),
            letter(
                "Beans",
                "Are the beans in? I'll bring the gloves on Saturday.",
            ),
        ],
    )
    .await;
    let spam_rows = listed(&server, &sam, "spam", 11).await;
    let caught = spam_rows
        .iter()
        .find(|row| row["subject"] == "Another offer")
        .expect("in Spam");
    let (shown, _) = opened(&server, &sam, "spam", caught).await;
    assert_eq!(shown["filtered"], true);
    assert_eq!(shown["failed_checks"], false);
    let inbox = listed(&server, &sam, "inbox", 21).await;
    assert!(inbox.iter().any(|row| row["subject"] == "Beans"));

    // Not spam teaches it, and undoing a mark takes the lesson back.
    let change = json!({ "in": "spam", "conversations": [caught["id"]], "change": "restore" });
    let undo = ok(&server, &sam, "POST", "/changes", Some(change)).await;
    assert_eq!(filter().await["good"], 21);
    let (shown, _) = opened(&server, &sam, "inbox", caught).await;
    assert_eq!(
        shown["filtered"], false,
        "out of Spam, it's the person's word"
    );
    ok(&server, &sam, "POST", "/changes/undo", Some(undo)).await;
    let learned = filter().await;
    assert_eq!(
        (learned["spam"].clone(), learned["good"].clone()),
        (json!(10), json!(20))
    );

    // Starting over forgets everything, so nothing more is moved.
    ok(&server, &sam, "DELETE", "/filter", None).await;
    let learned = filter().await;
    assert_eq!(
        (learned["spam"].clone(), learned["ready"].clone()),
        (json!(0), json!(false))
    );
    let owner = server.sam;
    let words: i64 = server
        .services
        .db
        .read(move |conn| {
            conn.query_row(
                "SELECT count(*) FROM mail_spam_words WHERE owner_id = ?1",
                [owner.as_uuid()],
                |row| row.get(0),
            )
        })
        .await
        .unwrap();
    assert_eq!(words, 0, "nothing it learned stays");
    send_all(&world, &org, &[letter("Yet another offer", PILLS)]).await;
    let inbox = listed(&server, &sam, "inbox", 22).await;
    assert!(
        inbox
            .iter()
            .any(|row| row["subject"] == "Yet another offer")
    );
}

#[tokio::test]
async fn people_youve_written_to_are_never_filtered() {
    let (world, server, _, org) = set_up().await;
    let sam = server.sign_in(server.sam).await;
    train(&world, &server, &sam, &org).await;
    // Sam has written to Lee.
    let owner = server.sam;
    server
        .services
        .db
        .write(move |tx| {
            tx.execute(
                "INSERT INTO mail_known (owner_id, address, last_at) VALUES (?1, ?2, '2026-12-01')",
                (owner.as_uuid(), "lee@example.org"),
            )
        })
        .await
        .unwrap();
    send_all(&world, &org, &[letter("Offer from Lee", PILLS)]).await;
    let inbox = listed(&server, &sam, "inbox", 21).await;
    assert!(inbox.iter().any(|row| row["subject"] == "Offer from Lee"));
}

#[tokio::test]
async fn mail_read_and_kept_for_a_week_is_learned_as_good() {
    let (world, mut server, _, org) = set_up().await;
    let sam = server.sign_in(server.sam).await;
    send_all(
        &world,
        &org,
        &[
            letter("Kept", GARDEN),
            letter("Never read", GARDEN),
            letter("In Spam", GARDEN),
            letter("Thrown away", GARDEN),
        ],
    )
    .await;
    let rows = listed(&server, &sam, "inbox", 4).await;
    let id_of =
        |subject: &str| rows.iter().find(|row| row["subject"] == subject).unwrap()["id"].clone();
    let read = json!({
        "in": "inbox",
        "conversations": [id_of("Kept"), id_of("In Spam"), id_of("Thrown away")],
        "change": "read"
    });
    ok(&server, &sam, "POST", "/changes", Some(read)).await;
    let trash =
        json!({ "in": "inbox", "conversations": [id_of("Thrown away")], "change": "trash" });
    ok(&server, &sam, "POST", "/changes", Some(trash)).await;
    let spam = json!({ "in": "inbox", "conversations": [id_of("In Spam")], "change": "spam" });
    ok(&server, &sam, "POST", "/changes", Some(spam)).await;
    // A week and a day later.
    server
        .services
        .db
        .write(|tx| {
            tx.execute(
                "UPDATE mail_arrivals SET arrived_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-8 days')",
                (),
            )
        })
        .await
        .unwrap();
    // One that came today, read, waits its week.
    send_all(&world, &org, &[letter("Fresh", GARDEN)]).await;
    let rows = listed(&server, &sam, "inbox", 3).await;
    let fresh = rows.iter().find(|row| row["subject"] == "Fresh").unwrap();
    let read = json!({ "in": "inbox", "conversations": [fresh["id"]], "change": "read" });
    ok(&server, &sam, "POST", "/changes", Some(read)).await;
    server.restart().await;
    let sam = server.sign_in(server.sam).await;
    for _ in 0..200 {
        let learned = ok(&server, &sam, "GET", "/filter", None).await;
        if learned["good"] != 0 {
            // The one in Spam stays learned as spam, and the unread, the
            // trashed, and the fresh one wait.
            assert_eq!(
                (learned["good"].clone(), learned["spam"].clone()),
                (json!(1), json!(1))
            );
            // And it's learned as in the tab it was kept in.
            for _ in 0..200 {
                let tabs = ok(&server, &sam, "GET", "/tabs", None).await;
                if tabs["learned"] != json!({}) {
                    assert_eq!(tabs["learned"], json!({ "primary": 1 }));
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("the kept message's tab was never learned");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the kept message was never learned");
}

/// A message from `from` at example.org, with headers of its own.
fn sent_as(from: &str, subject: &str, headers: &str, text: &str) -> String {
    format!(
        "From: <{from}>\r\nTo: sam@example.com\r\nSubject: {subject}\r\n{headers}\
         Date: Mon, 14 Dec 2026 10:00:00 +0800\r\nMessage-ID: <{subject}@example.org>\r\n\
         \r\n{text}\r\n"
    )
}

const ONE_CLICK: &str = "List-Unsubscribe: <https://shop.example/u>\r\n\
                         List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n";
const DISCUSSION: &str = "List-Id: <beans.lists.example.org>\r\n\
                          List-Post: <mailto:beans@lists.example.org>\r\n";

/// The subjects of the conversations in one of Sam's inbox tabs, once
/// there are `count`.
async fn in_tab(server: &Server, sam: &str, tab: &str, count: usize) -> Vec<String> {
    let mut subjects = Vec::new();
    for _ in 0..200 {
        let found = ok(
            server,
            sam,
            "GET",
            &format!("/conversations?in=inbox&tab={tab}"),
            None,
        )
        .await;
        subjects = found["conversations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["subject"].as_str().unwrap().to_owned())
            .collect();
        let read = found["conversations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["preview"] != "");
        if subjects.len() == count && read {
            subjects.sort();
            return subjects;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{tab} never had {count}: {subjects:?}");
}

async fn move_to(server: &Server, sam: &str, tab: &str, ids: Vec<Value>) -> Value {
    let change = json!({ "in": "inbox", "conversations": ids, "change": "tab", "tab": tab });
    ok(server, sam, "POST", "/changes", Some(change)).await
}

#[tokio::test]
async fn mail_from_outside_is_sorted_into_tabs() {
    let (world, server, _, org) = set_up().await;
    let sam = server.sign_in(server.sam).await;
    let owner = server.sam;
    // Sam has written to the newsletter at news@.
    ok(&server, &sam, "GET", "/mailboxes", None).await;
    server
        .services
        .db
        .write(move |tx| {
            tx.execute(
                "INSERT INTO mail_known (owner_id, address, last_at) VALUES (?1, ?2, '2026-12-01')",
                (owner.as_uuid(), "news@example.org"),
            )
        })
        .await
        .unwrap();
    send_all(
        &world,
        &org,
        &[
            letter("Hello", GARDEN),
            sent_as("deals@example.org", "Sale", ONE_CLICK, "Half off."),
            sent_as("beans@example.org", "Beans", DISCUSSION, "Who has seeds?"),
            sent_as(
                "no-reply@example.org",
                "Receipt",
                "",
                "Thanks for your order.",
            ),
            sent_as("news@example.org", "News", ONE_CLICK, "This week."),
        ],
    )
    .await;
    assert_eq!(in_tab(&server, &sam, "primary", 2).await, ["Hello", "News"]);
    assert_eq!(in_tab(&server, &sam, "promotions", 1).await, ["Sale"]);
    assert_eq!(in_tab(&server, &sam, "forums", 1).await, ["Beans"]);
    assert_eq!(in_tab(&server, &sam, "updates", 1).await, ["Receipt"]);
    assert_eq!(
        in_tab(&server, &sam, "social", 0).await,
        Vec::<String>::new()
    );
    listed(&server, &sam, "inbox", 5).await;

    // The Inbox counts Primary's unread, and only Primary's mail rang.
    let mailboxes = ok(&server, &sam, "GET", "/mailboxes", None).await;
    assert_eq!(
        mailboxes["tabs"],
        json!({
            "shown": ["promotions", "social", "updates", "forums"],
            "unread": { "primary": 2, "promotions": 1, "updates": 1, "forums": 1 }
        })
    );
    let inbox = mailboxes["mailboxes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|one| one["role"] == "inbox")
        .unwrap();
    assert_eq!(inbox["count"], 2);
    let bell = ok(&server, &sam, "GET", "/bell", None).await;
    let mut rang: Vec<&str> = bell
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["subject"].as_str().unwrap())
        .collect();
    rang.sort();
    assert_eq!(rang, ["Hello", "News"]);

    // Moving a conversation, and undoing it.
    let found = ok(
        &server,
        &sam,
        "GET",
        "/conversations?in=inbox&tab=promotions",
        None,
    )
    .await;
    let sale = found["conversations"][0]["id"].clone();
    let undo = move_to(&server, &sam, "primary", vec![sale.clone()]).await;
    assert_eq!(
        in_tab(&server, &sam, "promotions", 0).await,
        Vec::<String>::new()
    );
    assert_eq!(
        in_tab(&server, &sam, "primary", 3).await,
        ["Hello", "News", "Sale"]
    );
    let tabs = ok(&server, &sam, "GET", "/tabs", None).await;
    assert_eq!(tabs["learned"], json!({ "primary": 1 }));
    ok(&server, &sam, "POST", "/changes/undo", Some(undo)).await;
    assert_eq!(in_tab(&server, &sam, "promotions", 1).await, ["Sale"]);
    let tabs = ok(&server, &sam, "GET", "/tabs", None).await;
    assert_eq!(tabs["learned"], json!({}), "an undone move is forgotten");

    // A sender chosen for a tab goes there from now on, whatever it says.
    ok(
        &server,
        &sam,
        "PUT",
        "/tabs/senders/Deals@example.org",
        Some(json!({ "tab": "social" })),
    )
    .await;
    send_all(
        &world,
        &org,
        &[sent_as(
            "deals@example.org",
            "Another sale",
            ONE_CLICK,
            "More off.",
        )],
    )
    .await;
    assert_eq!(in_tab(&server, &sam, "social", 1).await, ["Another sale"]);
    let tabs = ok(&server, &sam, "GET", "/tabs", None).await;
    assert_eq!(
        tabs["senders"],
        json!([{ "address": "deals@example.org", "tab": "social" }])
    );
    ok(
        &server,
        &sam,
        "DELETE",
        "/tabs/senders/deals@example.org",
        None,
    )
    .await;
    let tabs = ok(&server, &sam, "GET", "/tabs", None).await;
    assert_eq!(tabs["senders"], json!([]));

    // A tab that's off shows in Primary, and none is no tabs at all.
    let choose = json!({ "shown": ["promotions"] });
    ok(&server, &sam, "PUT", "/tabs", Some(choose)).await;
    assert_eq!(
        in_tab(&server, &sam, "primary", 5).await,
        ["Another sale", "Beans", "Hello", "News", "Receipt"]
    );
    let mailboxes = ok(&server, &sam, "GET", "/mailboxes", None).await;
    assert_eq!(mailboxes["tabs"]["shown"], json!(["promotions"]));
    ok(&server, &sam, "PUT", "/tabs", Some(json!({ "shown": [] }))).await;
    let mailboxes = ok(&server, &sam, "GET", "/mailboxes", None).await;
    let inbox = mailboxes["mailboxes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|one| one["role"] == "inbox")
        .unwrap();
    assert_eq!(
        inbox["count"], 6,
        "without tabs, the Inbox counts everything"
    );
    let (status, _) = server
        .api(&sam, "GET", "/conversations?in=inbox&tab=elsewhere", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

const OFFER: &str = "Exclusive members offer: save on our spring collection, free shipping \
                     this weekend only. Shop the collection now.";

#[tokio::test]
async fn the_sorter_learns_what_each_tab_is_like() {
    let (world, server, _, org) = set_up().await;
    let sam = server.sign_in(server.sam).await;
    // Sam's garden club's list looks like Forums, but Sam moves it to
    // Primary; shops' offers look like anyone's mail, but go to
    // Promotions.
    let club: Vec<String> = (0..10)
        .map(|n| {
            sent_as(
                "club@example.org",
                &format!("Garden {n}"),
                DISCUSSION,
                GARDEN,
            )
        })
        .collect();
    let offers: Vec<String> = (0..5)
        .map(|n| sent_as("shop@example.org", &format!("Offer {n}"), "", OFFER))
        .collect();
    send_all(&world, &org, &club).await;
    in_tab(&server, &sam, "forums", 10).await;
    let found = ok(
        &server,
        &sam,
        "GET",
        "/conversations?in=inbox&tab=forums",
        None,
    )
    .await;
    let ids: Vec<Value> = found["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].clone())
        .collect();
    move_to(&server, &sam, "primary", ids).await;
    send_all(&world, &org, &offers).await;
    in_tab(&server, &sam, "primary", 15).await;
    let found = ok(
        &server,
        &sam,
        "GET",
        "/conversations?in=inbox&tab=primary",
        None,
    )
    .await;
    let ids: Vec<Value> = found["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["subject"].as_str().unwrap().starts_with("Offer"))
        .map(|row| row["id"].clone())
        .collect();
    move_to(&server, &sam, "promotions", ids).await;
    let tabs = ok(&server, &sam, "GET", "/tabs", None).await;
    assert_eq!(tabs["learned"], json!({ "primary": 10, "promotions": 5 }));
    assert_eq!(tabs["ready"], true);

    // Now it sorts by what it learned, over what the headers say.
    send_all(
        &world,
        &org,
        &[
            sent_as("club@example.org", "Garden news", DISCUSSION, GARDEN),
            sent_as("shop@example.org", "Weekend offer", "", OFFER),
        ],
    )
    .await;
    assert_eq!(in_tab(&server, &sam, "promotions", 6).await.len(), 6);
    let primary = in_tab(&server, &sam, "primary", 11).await;
    assert!(primary.contains(&"Garden news".to_owned()), "{primary:?}");
    assert_eq!(
        in_tab(&server, &sam, "forums", 0).await,
        Vec::<String>::new()
    );

    // Starting over leaves it to the headers again.
    ok(&server, &sam, "DELETE", "/tabs/learned", None).await;
    let tabs = ok(&server, &sam, "GET", "/tabs", None).await;
    assert_eq!(
        (tabs["learned"].clone(), tabs["ready"].clone()),
        (json!({}), json!(false))
    );
    send_all(
        &world,
        &org,
        &[sent_as(
            "club@example.org",
            "Garden later",
            DISCUSSION,
            GARDEN,
        )],
    )
    .await;
    assert_eq!(in_tab(&server, &sam, "forums", 1).await, ["Garden later"]);
}

/// A DMARC report about example.com, as Google sends one: mail from this
/// server that passed, and some from elsewhere that didn't.
fn report_message(id: &str) -> String {
    use std::io::Write;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let row = |source: &str, count: u32, result: &str| {
        format!(
            "<record><row><source_ip>{source}</source_ip><count>{count}</count>\
             <policy_evaluated><disposition>none</disposition><dkim>{result}</dkim>\
             <spf>{result}</spf></policy_evaluated></row>\
             <identifiers><header_from>example.com</header_from></identifiers></record>"
        )
    };
    let xml = format!(
        "<?xml version=\"1.0\"?><feedback><report_metadata><org_name>example.org</org_name>\
         <report_id>{id}</report_id><date_range><begin>{}</begin><end>{now}</end></date_range>\
         </report_metadata><policy_published><domain>example.com</domain><p>none</p>\
         </policy_published>{}{}</feedback>",
        now - 86_400,
        row(HERE, 12, "pass"),
        row("203.0.113.66", 3, "fail"),
    );
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(xml.as_bytes()).unwrap();
    let file = Base64::encode_string(&gzip.finish().unwrap());
    format!(
        "From: DMARC <dmarc@example.org>\r\nTo: dmarc-reports@example.com\r\n\
         Subject: Report domain: example.com Submitter: example.org Report-ID: {id}\r\n\
         Date: Mon, 14 Dec 2026 10:00:00 +0800\r\nMessage-ID: <{id}@example.org>\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\nThis is a DMARC aggregate report.\r\n\
         --b\r\nContent-Type: application/gzip; name=\"report.xml.gz\"\r\n\
         Content-Disposition: attachment; filename=\"report.xml.gz\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{file}\r\n--b--\r\n"
    )
}

#[tokio::test]
async fn reports_about_the_domain_are_read_and_summed_up() {
    let (world, server, bearer, org) = set_up().await;
    let policy = "_dmarc.example.com";
    assert_eq!(world.texts_at(policy), ["v=DMARC1; p=none"]);
    // They're asked for once the domain's mail comes here.
    ok(
        &server,
        &bearer,
        "POST",
        "/domains/example.com/receiving",
        None,
    )
    .await;
    assert_eq!(
        world.texts_at(policy),
        ["v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com"]
    );
    let path = "/domains/example.com/reports";
    let none = ok(&server, &bearer, "GET", path, None).await;
    assert_eq!(
        (&none["reports"], &none["receiving"], &none["address"]),
        (&json!(0), &json!(true), &json!("dmarc-reports@example.com"))
    );

    let mut client = Client::connect(&world, ORG).await;
    client.say("EHLO mx.example.org").await;
    let to = ["dmarc-reports@example.com"];
    for _ in 0..2 {
        // Sent again, it counts once.
        let said = client
            .send("dmarc@example.org", &to, &org.signed(&report_message("r1")))
            .await;
        assert!(said.iter().all(|line| line.starts_with('2')), "{said:?}");
    }
    // One from somewhere that fails the checks is taken and dropped.
    let mut stranger = Client::connect(&world, STRANGER).await;
    stranger.say("EHLO pretender.example").await;
    let said = stranger
        .send("dmarc@example.org", &to, &report_message("r2"))
        .await;
    assert!(said.last().unwrap().starts_with("250 "), "{said:?}");

    let summed = ok(&server, &bearer, "GET", path, None).await;
    assert_eq!(summed["reports"], 1);
    assert_eq!(summed["reporters"], json!(["example.org"]));
    assert_eq!(
        (&summed["messages"], &summed["failed"]),
        (&json!(15), &json!(3))
    );
    assert_eq!(summed["here"], HERE);
    // Mail from elsewhere that failed comes first.
    assert_eq!(
        summed["sources"],
        json!([
            { "address": "203.0.113.66", "messages": 3, "passed": 0, "reporters": ["example.org"] },
            { "address": HERE, "messages": 12, "passed": 12, "reporters": ["example.org"] },
        ])
    );
    // Nobody's Inbox has them.
    let inbox = ok(&server, &bearer, "GET", "/conversations?in=inbox", None).await;
    assert_eq!(inbox["conversations"], json!([]));
    // And nobody can have the address.
    let people = ok(
        &server,
        &bearer,
        "GET",
        "/domains/example.com/addresses",
        None,
    )
    .await;
    let mut taken = people.clone();
    taken["people"][0]["name"] = json!("dmarc-reports");
    let (status, _) = server
        .api(
            &bearer,
            "PUT",
            "/domains/example.com/addresses",
            Some(taken),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Once the mail goes elsewhere again, so do the reports.
    ok(
        &server,
        &bearer,
        "DELETE",
        "/domains/example.com/receiving",
        None,
    )
    .await;
    assert_eq!(world.texts_at(policy), ["v=DMARC1; p=none"]);
}
