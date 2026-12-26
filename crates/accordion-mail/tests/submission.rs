//! Mail apps sending, on ports 465 and 587, with mail app passwords.

mod common;

use std::sync::Arc;
use std::time::Duration;

use accordion_core::identity::AppPasswordUse;
use accordion_mail::Role;
use base64ct::{Base64, Encoding};
use common::world::{HERE, Post, World};
use common::{Server, start_in};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_rustls::TlsConnector;

#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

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
    let path = "/domains/example.com/addresses";
    let people = ok(server, bearer, "GET", path, None).await;
    ok(server, bearer, "PUT", path, Some(people)).await;
}

async fn password(server: &Server, use_for: AppPasswordUse) -> String {
    let (secret, _) = server
        .services
        .identity
        .create_app_password(server.sam, use_for, "Thunderbird")
        .await
        .unwrap();
    secret.as_str().to_owned()
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// A mail app's side of a connection for sending.
struct App {
    talk: BufReader<Box<dyn Stream>>,
}

impl App {
    async fn connect(world: &World, starttls: bool) -> Self {
        let stream = world.submit("192.168.1.20", starttls).await;
        let mut app = Self {
            talk: BufReader::new(Box::new(stream)),
        };
        assert!(app.reply().await.starts_with("220 "));
        app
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
                ServerName::try_from("home.example.com").unwrap(),
                self.talk.into_inner(),
            )
            .await
            .unwrap();
        Self {
            talk: BufReader::new(Box::new(stream)),
        }
    }

    async fn sign_in(&mut self, username: &str, password: &str) -> String {
        let plain = Base64::encode_string(format!("\0{username}\0{password}").as_bytes());
        self.say(&format!("AUTH PLAIN {plain}")).await
    }

    /// Sends a whole message, and returns what the server said to each
    /// step.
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

/// Trusts any certificate, for the test's own.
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

/// The messages in someone's mailbox, once there are `count`.
async fn messages_in(server: &Server, owner: accordion_types::UserId, role: Role, count: usize) {
    let mailbox = server.store.mailbox(owner, role).await.unwrap();
    for _ in 0..200 {
        let found = server.store.messages(owner, mailbox, 50).await.unwrap();
        if found.len() == count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{role:?} never had {count}");
}

#[tokio::test]
async fn mail_apps_send_through_mails_queue() {
    let (world, gmail) = world().await;
    let server = start_in(&world).await;
    let alex = server.sign_in(server.alex).await;
    set_up(&server, &alex).await;
    let files = password(&server, AppPasswordUse::Dav).await;
    let mail = password(&server, AppPasswordUse::Mail).await;

    // Port 465 is encrypted from the start, so signing in is offered at
    // once, and nothing goes before it.
    let mut app = App::connect(&world, false).await;
    let hello = app.say("EHLO laptop").await;
    assert!(hello.contains("AUTH PLAIN LOGIN"), "{hello}");
    assert!(!hello.contains("STARTTLS"), "{hello}");
    let said = app.say("MAIL FROM:<sam@example.com>").await;
    assert!(said.starts_with("530 "), "{said}");
    for wrong in [files.as_str(), "abcdefghijklmnop"] {
        let said = app.sign_in("sam", wrong).await;
        assert!(said.starts_with("535 "), "{said}");
    }
    // Someone else's name to act for isn't taken.
    let acting = Base64::encode_string(format!("alex\0sam\0{mail}").as_bytes());
    let said = app.say(&format!("AUTH PLAIN {acting}")).await;
    assert!(said.starts_with("501 "), "{said}");
    let said = app.sign_in("sam@example.com", &mail).await;
    assert!(said.starts_with("235 "), "{said}");

    // An address nobody here has is refused straight away. (Until
    // example.com's mail comes here, its other names go where they always
    // have.)
    let said = app.say("MAIL FROM:<sam@example.com>").await;
    assert!(said.starts_with("250 "), "{said}");
    let said = app.say("RCPT TO:<nobody@home.example.com>").await;
    assert!(said.starts_with("550 "), "{said}");
    assert!(app.say("RSET").await.starts_with("250 "));

    // To someone here, someone outside, and someone outside in Bcc. The
    // app left out the date, which the message gets.
    let message = "From: Sam <sam@example.com>\r\nTo: Alex <alex@example.com>, lee@gmail.com\r\n\
Bcc: kim@gmail.com\r\nSubject: Dinner\r\nMessage-ID: <dinner@laptop.example>\r\n\r\n\
Seven o'clock?\r\n.Bring dessert.\r\n";
    let said = app
        .send(
            "sam@example.com",
            &["alex@example.com", "lee@gmail.com", "kim@gmail.com"],
            message,
        )
        .await;
    assert!(
        said.iter()
            .all(|one| one.starts_with('2') || one.starts_with("354")),
        "{said:#?}"
    );
    let got = gmail.took(1).await.remove(0);
    assert_eq!(got.from, "sam@example.com");
    assert_eq!(got.to, ["lee@gmail.com", "kim@gmail.com"]);
    let text = String::from_utf8(got.message.clone()).unwrap();
    assert!(text.starts_with("DKIM-Signature: v=1;"), "{text}");
    assert!(text.contains("\r\nDate: "), "{text}");
    assert!(text.contains("<dinner@laptop.example>"), "{text}");
    assert!(text.contains("\r\n.Bring dessert."), "{text}");
    assert!(!text.contains("kim@gmail.com"), "{text}");

    // Alex has it, and Sam's Sent has one copy, read, with the Bcc.
    messages_in(&server, server.alex, Role::Inbox, 1).await;
    messages_in(&server, server.sam, Role::Sent, 1).await;
    let sent_box = server.store.mailbox(server.sam, Role::Sent).await.unwrap();
    let sent = server
        .store
        .messages(server.sam, sent_box, 10)
        .await
        .unwrap();
    let (_, read) = server.read(server.sam, sent[0].id).await;
    assert_eq!(read.bcc[0].address, "kim@gmail.com");
    assert_eq!(read.message_id.as_deref(), Some("dinner@laptop.example"));

    // From someone else, or from two at once, doesn't go.
    let theirs = "From: alex@example.com\r\nTo: lee@gmail.com\r\nSubject: Hi\r\n\r\nHi.\r\n";
    let said = app
        .send("alex@example.com", &["lee@gmail.com"], theirs)
        .await;
    assert!(said.last().unwrap().starts_with("550 5.7.1"), "{said:#?}");
    let both = "From: sam@example.com, alex@example.com\r\nTo: lee@gmail.com\r\nSubject: Hi\r\n\r\nHi.\r\n";
    let said = app.send("sam@example.com", &["lee@gmail.com"], both).await;
    assert!(said.last().unwrap().starts_with("550 5.7.1"), "{said:#?}");
    // Sam's address on the server's own name works too, without a
    // Message-ID, which it gets.
    let own = "From: sam@home.example.com\r\nTo: alex@example.com\r\nSubject: Again\r\n\r\nHi.\r\n";
    let said = app
        .send("sam@home.example.com", &["alex@example.com"], own)
        .await;
    assert!(said.last().unwrap().starts_with("250 "), "{said:#?}");
    messages_in(&server, server.alex, Role::Inbox, 2).await;
    let sent = server
        .store
        .messages(server.sam, sent_box, 10)
        .await
        .unwrap();
    assert_eq!(sent.len(), 2);
    let mut ids = Vec::new();
    for one in &sent {
        let (_, read) = server.read(server.sam, one.id).await;
        ids.push(read.message_id.unwrap());
    }
    ids.retain(|id| id != "dinner@laptop.example");
    assert!(ids[0].ends_with("@home.example.com"), "{ids:?}");
    assert_eq!(gmail.took(1).await.len(), 1, "nothing else went out");

    // An alias of Sam's works as From.
    let sam = server.sign_in(server.sam).await;
    let alias = json!({ "address": "chef@example.com" });
    ok(&server, &sam, "POST", "/aliases", Some(alias)).await;
    let from_alias = "From: Chef <Chef@Example.com>\r\nTo: lee@gmail.com\r\nSubject: Menu\r\n\
Message-ID: <menu@laptop.example>\r\n\r\nSoup.\r\n";
    let said = app
        .send("chef@example.com", &["lee@gmail.com"], from_alias)
        .await;
    assert!(said.last().unwrap().starts_with("250 "), "{said:#?}");
    let got = gmail.took(2).await.remove(1);
    assert_eq!(got.from, "chef@example.com");

    // The copy the app saves to Sent after is dropped, so Sent keeps one.
    messages_in(&server, server.sam, Role::Sent, 3).await;
    let (read, mut write) = world.visit("192.168.1.20", true).await.into_split();
    let mut read = BufReader::new(read);
    let mut line = String::new();
    read.read_line(&mut line).await.unwrap();
    let append = format!(
        "a1 LOGIN sam {mail}\r\na2 APPEND Sent (\\Seen) {{{}+}}\r\n{from_alias}\r\n",
        from_alias.len()
    );
    write.write_all(append.as_bytes()).await.unwrap();
    loop {
        line.clear();
        read.read_line(&mut line).await.unwrap();
        assert!(!line.is_empty(), "the server hung up");
        if line.starts_with("a2 ") {
            break;
        }
    }
    assert!(line.starts_with("a2 OK [APPENDUID "), "{line}");
    messages_in(&server, server.sam, Role::Sent, 3).await;
}

#[tokio::test]
async fn port_587_signs_in_only_after_starttls() {
    let world = World::new();
    let server = start_in(&world).await;
    let mail = password(&server, AppPasswordUse::Mail).await;

    let mut app = App::connect(&world, true).await;
    let hello = app.say("EHLO laptop").await;
    assert!(hello.contains("STARTTLS"), "{hello}");
    assert!(!hello.contains("AUTH"), "{hello}");
    let said = app.sign_in("sam", &mail).await;
    assert!(said.starts_with("538 "), "{said}");
    let said = app.say("MAIL FROM:<sam@home.example.com>").await;
    assert!(said.starts_with("530 "), "{said}");

    let mut app = app.encrypt().await;
    let hello = app.say("EHLO laptop").await;
    assert!(hello.contains("AUTH PLAIN LOGIN"), "{hello}");
    assert!(!hello.contains("STARTTLS"), "{hello}");
    // LOGIN asks for each in turn.
    assert_eq!(app.say("AUTH LOGIN").await, "334 VXNlcm5hbWU6\r\n");
    assert_eq!(
        app.say(&Base64::encode_string(b"sam")).await,
        "334 UGFzc3dvcmQ6\r\n"
    );
    let said = app.say(&Base64::encode_string(mail.as_bytes())).await;
    assert!(said.starts_with("235 "), "{said}");

    let message = "From: sam@home.example.com\r\nTo: alex@home.example.com\r\nSubject: Hello\r\n\
Message-ID: <hello@laptop.example>\r\nDate: Sat, 26 Dec 2026 10:00:00 +0800\r\n\r\nHi Alex.\r\n";
    let said = app
        .send("sam@home.example.com", &["alex@home.example.com"], message)
        .await;
    assert!(said.last().unwrap().starts_with("250 "), "{said:#?}");
    messages_in(&server, server.alex, Role::Inbox, 1).await;
    messages_in(&server, server.sam, Role::Sent, 1).await;

    // Without an account elsewhere, nobody outside can be written to.
    let outside = "From: sam@home.example.com\r\nTo: lee@gmail.com\r\nSubject: Hi\r\n\r\nHi.\r\n";
    let said = app
        .send("sam@home.example.com", &["lee@gmail.com"], outside)
        .await;
    assert!(said.last().unwrap().starts_with("550 5.1.0"), "{said:#?}");

    // Deleting the password stops an app that's still connected.
    let passwords = server
        .services
        .identity
        .app_passwords(server.sam)
        .await
        .unwrap();
    for one in passwords {
        server
            .services
            .identity
            .delete_app_password(server.sam, one.id)
            .await
            .unwrap();
    }
    let said = app.say("MAIL FROM:<sam@home.example.com>").await;
    assert!(said.starts_with("250 "), "{said}");
    let said = app.say("RCPT TO:<alex@home.example.com>").await;
    assert!(said.starts_with("530 "), "{said}");
}
