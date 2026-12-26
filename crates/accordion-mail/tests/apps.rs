//! Mail apps: IMAP on the home network, with mail app passwords.

mod common;

use std::sync::Arc;
use std::time::Duration;

use accordion_core::identity::AppPasswordUse;
use accordion_mail::{Error, Role};
use common::Server;
use common::world::World;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const SAM: &str = "sam@home.example.com";

/// A mail app, as far as these tests need one.
struct App {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    tags: u32,
    greeting: String,
}

impl App {
    async fn connect(world: &Arc<World>, from: &str, encrypted: bool) -> Self {
        let (read, writer) = world.visit(from, encrypted).await.into_split();
        let mut app = Self {
            reader: BufReader::new(read),
            writer,
            tags: 0,
            greeting: String::new(),
        };
        app.greeting = app.line().await;
        app
    }

    /// One response, with any literals in it.
    async fn line(&mut self) -> String {
        let read = async {
            let mut whole = Vec::new();
            loop {
                let mut line = Vec::new();
                self.reader.read_until(b'\n', &mut line).await.unwrap();
                assert!(!line.is_empty(), "the server hung up");
                whole.extend_from_slice(&line);
                let text = String::from_utf8_lossy(&line);
                let literal = text
                    .trim_end()
                    .strip_suffix('}')
                    .and_then(|start| start.rsplit_once('{'))
                    .and_then(|(_, size)| size.parse::<usize>().ok());
                match literal {
                    Some(size) => {
                        let mut bytes = vec![0; size];
                        self.reader.read_exact(&mut bytes).await.unwrap();
                        whole.extend_from_slice(&bytes);
                    }
                    None => return String::from_utf8_lossy(&whole).into_owned(),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), read)
            .await
            .expect("an answer in time")
    }

    async fn send(&mut self, bytes: &str) {
        self.writer.write_all(bytes.as_bytes()).await.unwrap();
    }

    /// Sends a command, and returns what came before its tagged answer,
    /// and that answer.
    async fn command(&mut self, command: &str) -> (Vec<String>, String) {
        self.tags += 1;
        let tag = format!("t{}", self.tags);
        self.send(&format!("{tag} {command}\r\n")).await;
        let mut untagged = Vec::new();
        loop {
            let line = self.line().await;
            if let Some(rest) = line.strip_prefix(&format!("{tag} ")) {
                return (untagged, rest.trim_end().to_owned());
            }
            untagged.push(line.trim_end().to_owned());
        }
    }

    /// A command that must work.
    async fn ok(&mut self, command: &str) -> Vec<String> {
        let (untagged, done) = self.command(command).await;
        assert!(done.starts_with("OK"), "{command}: {done}\n{untagged:#?}");
        untagged
    }
}

fn message(subject: &str, id: u32, text: &str) -> String {
    format!(
        "From: Alex <alex@home.example.com>\r\nTo: {SAM}\r\nSubject: {subject}\r\n\
         Message-ID: <{id}@home.example.com>\r\nDate: Thu, 24 Dec 2026 10:00:00 +0800\r\n\r\n{text}\r\n"
    )
}

async fn mail_password(server: &Server) -> String {
    let (secret, _) = server
        .services
        .identity
        .create_app_password(server.sam, AppPasswordUse::Mail, "Thunderbird")
        .await
        .unwrap();
    secret.as_str().to_owned()
}

#[tokio::test]
async fn mail_apps_sign_in_only_with_a_mail_app_password() {
    let world = World::new();
    let server = common::start_in(&world).await;
    let password = mail_password(&server).await;
    let (files, _) = server
        .services
        .identity
        .create_app_password(server.sam, AppPasswordUse::Dav, "Files")
        .await
        .unwrap();

    let mut app = App::connect(&world, "192.168.1.20", true).await;
    assert!(app.greeting.contains("AUTH=PLAIN"), "{}", app.greeting);
    // Nothing but signing in works before it.
    let (_, done) = app.command("SELECT INBOX").await;
    assert!(done.starts_with("BAD"), "{done}");
    for wrong in ["correct horse", files.as_str(), "abcdefghijklmnop"] {
        let (_, done) = app.command(&format!("LOGIN sam \"{wrong}\"")).await;
        assert!(done.starts_with("NO [AUTHENTICATIONFAILED]"), "{done}");
    }
    // An address of theirs works as the username, and so does PLAIN.
    let plain = base64(&format!("\0{SAM}\0{password}"));
    let (_, done) = app.command(&format!("AUTHENTICATE PLAIN {plain}")).await;
    assert!(done.starts_with("OK"), "{done}");
    assert!(done.contains("CONDSTORE"), "{done}");

    // Without encryption, only this computer may sign in.
    let mut plain_app = App::connect(&world, "192.168.1.21", false).await;
    assert!(
        plain_app.greeting.contains("LOGINDISABLED"),
        "{}",
        plain_app.greeting
    );
    let (_, done) = plain_app.command(&format!("LOGIN sam {password}")).await;
    assert!(done.starts_with("NO [PRIVACYREQUIRED]"), "{done}");
    let mut local = App::connect(&world, "127.0.0.1", false).await;
    local.ok(&format!("LOGIN sam {password}")).await;

    // Commands it can't read are answered, and too many end it.
    let (_, done) = local.command("FETCH").await;
    assert!(done.starts_with("BAD"), "{done}");
    local.ok("LOGOUT").await;
}

#[tokio::test]
async fn mail_apps_read_flag_and_search_mail() {
    let world = World::new();
    let mut server = common::start_in(&world).await;
    let sam = server.sam;
    let lunch = server
        .deliver(
            sam,
            &message("Lunch on Friday", 1, "Shall we try the noodle place?"),
        )
        .await;
    let attachment = "From: Alex <alex@home.example.com>\r\nTo: sam@home.example.com\r\nSubject: Invoice 42\r\n\
Message-ID: <2@home.example.com>\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHere it is.\r\n\
--b\r\nContent-Type: application/pdf; name=\"invoice.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--b--\r\n";
    let invoice = server.deliver(sam, attachment).await;
    let label = server.store.make_label(sam, "Work/Invoices").await.unwrap();
    server
        .store
        .arrange(sam, &[invoice], &[label], &[])
        .await
        .unwrap();
    server.restart().await;
    server.settle().await;
    let password = mail_password(&server).await;

    let mut app = App::connect(&world, "192.168.1.20", true).await;
    app.ok(&format!("LOGIN sam {password}")).await;

    // Labels are folders, nested at their slashes, and Mail's own are
    // marked for what they are.
    let listed = app.ok("LIST \"\" \"*\"").await;
    assert_eq!(listed[0], "* LIST (\\NoInferiors) \"/\" \"INBOX\"");
    let has = |text: &str| listed.iter().any(|line| line == text);
    assert!(has("* LIST (\\NoInferiors) \"/\" \"INBOX\""), "{listed:#?}");
    assert!(
        has("* LIST (\\NoInferiors \\Sent) \"/\" \"Sent\""),
        "{listed:#?}"
    );
    assert!(
        has("* LIST (\\NoInferiors \\Junk) \"/\" \"Spam\""),
        "{listed:#?}"
    );
    assert!(has("* LIST (\\HasChildren) \"/\" \"Work\""), "{listed:#?}");
    assert!(
        has("* LIST (\\HasNoChildren) \"/\" \"Work/Invoices\""),
        "{listed:#?}"
    );
    assert_eq!(
        app.ok("LIST \"\" \"%\"")
            .await
            .iter()
            .filter(|line| line.contains("Work/"))
            .count(),
        0
    );
    let status = app
        .ok("STATUS \"Work/Invoices\" (MESSAGES UNSEEN UIDNEXT)")
        .await;
    assert_eq!(
        status,
        ["* STATUS \"Work/Invoices\" (MESSAGES 1 UNSEEN 1 UIDNEXT 2)"]
    );

    let opened = app.ok("SELECT INBOX").await;
    assert!(opened.contains(&"* 2 EXISTS".to_owned()), "{opened:#?}");
    assert!(
        opened
            .iter()
            .any(|line| line.starts_with("* OK [HIGHESTMODSEQ ")),
        "{opened:#?}"
    );
    assert!(
        opened
            .iter()
            .any(|line| line.starts_with("* OK [UIDVALIDITY ")),
        "{opened:#?}"
    );

    let fetched = app
        .ok("UID FETCH 1:* (FLAGS RFC822.SIZE INTERNALDATE ENVELOPE BODY.PEEK[HEADER.FIELDS (Subject)])")
        .await;
    assert_eq!(fetched.len(), 2, "{fetched:#?}");
    assert!(
        fetched[0].starts_with("* 1 FETCH (UID 1 FLAGS () RFC822.SIZE "),
        "{}",
        fetched[0]
    );
    assert!(
        fetched[0].contains(" INTERNALDATE \"") && !fetched[0].contains("1970"),
        "{}",
        fetched[0]
    );
    assert!(fetched[0].contains("\"Lunch on Friday\""), "{}", fetched[0]);
    assert!(
        fetched[0].contains("((\"Alex\" NIL \"alex\" \"home.example.com\"))"),
        "{}",
        fetched[0]
    );
    assert!(
        fetched[0]
            .contains("BODY[HEADER.FIELDS (Subject)] {28}\r\nSubject: Lunch on Friday\r\n\r\n"),
        "{}",
        fetched[0]
    );
    assert!(fetched[1].contains("\"Invoice 42\""), "{}", fetched[1]);

    let structure = app.ok("FETCH 2 BODYSTRUCTURE").await;
    assert!(
        structure[0]
            .contains("(\"application\" \"pdf\" (\"name\" \"invoice.pdf\") NIL NIL \"base64\" 8"),
        "{structure:#?}"
    );
    let part = app.ok("FETCH 2 BODY.PEEK[2]").await;
    assert!(part[0].ends_with("BODY[2] {8}\r\nJVBERg==)"), "{part:#?}");

    // Reading a body marks it seen, here and on the web.
    let read = app.ok("FETCH 1 BODY[TEXT]").await;
    assert!(
        read[0].contains("Shall we try the noodle place?"),
        "{read:#?}"
    );
    assert!(read[0].contains("FLAGS (\\Seen)"), "{read:#?}");
    let flags = &server.store.message(sam, lunch).await.unwrap().flags;
    assert!(flags.contains(&accordion_mail::Flag::Seen), "{flags:?}");

    // Stars are \Flagged, and a conditional change leaves alone what
    // changed since.
    let stored = app.ok("STORE 2 +FLAGS (\\Flagged)").await;
    assert_eq!(stored, ["* 2 FETCH (FLAGS (\\Flagged))"]);
    let flags = &server.store.message(sam, invoice).await.unwrap().flags;
    assert!(flags.contains(&accordion_mail::Flag::Starred), "{flags:?}");
    let (_, done) = app
        .command("UID STORE 2 (UNCHANGEDSINCE 1) -FLAGS (\\Flagged)")
        .await;
    assert!(done.starts_with("OK [MODIFIED 2]"), "{done}");
    // Deleted is the folder's, until an EXPUNGE.
    app.ok("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    assert_eq!(app.ok("SEARCH DELETED").await, ["* SEARCH 1"]);
    assert_eq!(app.ok("SEARCH UNDELETED").await, ["* SEARCH 2"]);
    app.ok("STORE 1 -FLAGS.SILENT (\\Deleted)").await;

    // Searches ask Mail's index for words, and the rest the folder knows.
    assert_eq!(app.ok("SEARCH SUBJECT lunch").await, ["* SEARCH 1"]);
    assert_eq!(app.ok("UID SEARCH BODY noodle").await, ["* SEARCH 1"]);
    assert_eq!(app.ok("SEARCH UNSEEN").await, ["* SEARCH 2"]);
    assert_eq!(app.ok("SEARCH FLAGGED NOT SEEN").await, ["* SEARCH 2"]);
    assert_eq!(
        app.ok("SEARCH HEADER Message-ID <2@home.example.com>")
            .await,
        ["* SEARCH 2"]
    );
    assert_eq!(app.ok("SEARCH LARGER 100000").await, ["* SEARCH"]);

    // Examining opens without changing anything.
    let examined = app.ok("EXAMINE \"Work/Invoices\"").await;
    assert!(examined.contains(&"* OK [CLOSED] Closed the folder that was open".to_owned()));
    let (_, done) = app.command("STORE 1 +FLAGS (\\Seen)").await;
    assert!(done.starts_with("NO"), "{done}");
    app.ok("LOGOUT").await;

    // A deleted folder leaves nothing behind for apps to hear of.
    server.store.delete_label(sam, label).await.unwrap();
    let left: i64 = server
        .services
        .db
        .read(move |conn| {
            conn.query_row(
                "SELECT count(*) FROM mail_vanished WHERE mailbox_id = ?1",
                [label.as_uuid()],
                |row| row.get(0),
            )
        })
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn mail_apps_hear_changes_while_they_wait() {
    let world = World::new();
    let mut server = common::start_in(&world).await;
    let sam = server.sam;
    server
        .deliver(sam, &message("Lunch on Friday", 1, "Noodles?"))
        .await;
    server.deliver(sam, &message("Trip", 2, "Mountains.")).await;
    server.restart().await;
    server.settle().await;
    let password = mail_password(&server).await;
    let bearer = server.sign_in(sam).await;
    let alex = server.sign_in(server.alex).await;

    let mut app = App::connect(&world, "192.168.1.20", true).await;
    app.ok(&format!("LOGIN sam {password}")).await;
    app.ok("ENABLE QRESYNC").await;
    let opened = app.ok("SELECT INBOX").await;
    let modseq: u64 = opened
        .iter()
        .find_map(|line| {
            line.strip_prefix("* OK [HIGHESTMODSEQ ")?
                .split(']')
                .next()?
                .parse()
                .ok()
        })
        .unwrap();
    let validity: u32 = opened
        .iter()
        .find_map(|line| {
            line.strip_prefix("* OK [UIDVALIDITY ")?
                .split(']')
                .next()?
                .parse()
                .ok()
        })
        .unwrap();

    app.send("w IDLE\r\n").await;
    assert_eq!(app.line().await, "+ Waiting\r\n");

    // Starred on the web: the app hears of it.
    let (status, list) = server
        .api(&bearer, "GET", "/conversations?in=inbox", None)
        .await;
    assert!(status.is_success(), "{list}");
    let conversations = list["conversations"].as_array().unwrap().clone();
    let trip = conversations
        .iter()
        .find(|one| one["subject"] == "Trip")
        .unwrap()["id"]
        .clone();
    let lunch = conversations
        .iter()
        .find(|one| one["subject"] == "Lunch on Friday")
        .unwrap()["id"]
        .clone();
    let star = json!({ "in": "inbox", "conversations": [trip], "change": "star" });
    let (status, answer) = server.api(&bearer, "POST", "/changes", Some(star)).await;
    assert!(status.is_success(), "{answer}");
    let heard = app.line().await;
    assert!(
        heard.starts_with("* 2 FETCH (UID 2 FLAGS (\\Flagged) MODSEQ ("),
        "{heard}"
    );

    // New mail.
    let draft = json!({
        "to": [{ "name": null, "address": SAM }],
        "subject": "Tickets",
        "html": "<div>Booked.</div>",
        "text": "Booked.",
    });
    let (status, saved) = server.api(&alex, "POST", "/drafts", Some(draft)).await;
    assert!(status.is_success(), "{saved}");
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    let (status, sent) = server
        .api(
            &alex,
            "POST",
            &path,
            Some(json!({ "version": saved["version"] })),
        )
        .await;
    assert!(status.is_success(), "{sent}");
    loop {
        let heard = app.line().await;
        if heard == "* 3 EXISTS\r\n" {
            break;
        }
        assert!(
            heard.starts_with("* ") && heard.contains("FETCH"),
            "{heard}"
        );
    }

    // Archived on the web: it leaves the app's Inbox.
    let archive = json!({ "in": "inbox", "conversations": [lunch], "change": "archive" });
    let (status, answer) = server.api(&bearer, "POST", "/changes", Some(archive)).await;
    assert!(status.is_success(), "{answer}");
    loop {
        let heard = app.line().await;
        if heard == "* VANISHED 1\r\n" {
            break;
        }
        assert!(heard.contains("FETCH"), "{heard}");
    }
    app.send("DONE\r\n").await;
    assert!(app.line().await.starts_with("w OK"));

    // An app coming back hears what left while it was away.
    let mut again = App::connect(&world, "192.168.1.21", true).await;
    again.ok(&format!("LOGIN sam {password}")).await;
    again.ok("ENABLE QRESYNC").await;
    let resynced = again
        .ok(&format!("SELECT INBOX (QRESYNC ({validity} {modseq} 1:2))"))
        .await;
    assert!(
        resynced.contains(&"* VANISHED (EARLIER) 1".to_owned()),
        "{resynced:#?}"
    );
    assert!(
        resynced
            .iter()
            .any(|line| line.starts_with("* 1 FETCH (UID 2 FLAGS (\\Flagged) MODSEQ (")),
        "{resynced:#?}"
    );
    let (_, done) = again
        .command(&format!(
            "UID FETCH 1:* (FLAGS) (CHANGEDSINCE {modseq} VANISHED)"
        ))
        .await;
    assert!(done.starts_with("OK"), "{done}");

    // Without QRESYNC, a message that left is told by number, and never
    // during a FETCH by number, which would renumber what it says.
    let mut older = App::connect(&world, "192.168.1.22", true).await;
    older.ok(&format!("LOGIN sam {password}")).await;
    let opened = older.ok("SELECT INBOX").await;
    assert!(opened.contains(&"* 2 EXISTS".to_owned()), "{opened:#?}");
    let (status, list) = server
        .api(&bearer, "GET", "/conversations?in=inbox", None)
        .await;
    assert!(status.is_success(), "{list}");
    let tickets = list["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|one| one["subject"] == "Tickets")
        .unwrap()["id"]
        .clone();
    let archive = json!({ "in": "inbox", "conversations": [tickets], "change": "archive" });
    let (status, answer) = server.api(&bearer, "POST", "/changes", Some(archive)).await;
    assert!(status.is_success(), "{answer}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let fetched = older.ok("FETCH 1:2 (FLAGS)").await;
    assert!(
        fetched.iter().all(|line| !line.contains("EXPUNGE")),
        "{fetched:#?}"
    );
    let noop = older.ok("NOOP").await;
    assert!(noop.contains(&"* 2 EXPUNGE".to_owned()), "{noop:#?}");

    // A draft shows in Drafts, until it's waiting to be sent.
    let draft = json!({ "to": [{ "name": null, "address": "alex@home.example.com" }], "subject": "Plans", "html": "<div>Soon.</div>", "text": "Soon." });
    let (status, saved) = server.api(&bearer, "POST", "/drafts", Some(draft)).await;
    assert!(status.is_success(), "{saved}");
    let drafts = again.ok("STATUS Drafts (MESSAGES)").await;
    assert!(
        drafts.contains(&"* STATUS \"Drafts\" (MESSAGES 1)".to_owned()),
        "{drafts:#?}"
    );
    assert!(drafts.contains(&"* VANISHED 3".to_owned()), "{drafts:#?}");
    let opened = again.ok("SELECT Drafts").await;
    assert!(opened.contains(&"* 1 EXISTS".to_owned()), "{opened:#?}");
    let at: String = server
        .services
        .db
        .read(|conn| {
            conn.query_row(
                "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+1 hours')",
                [],
                |row| row.get(0),
            )
        })
        .await
        .unwrap();
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    let later = json!({ "version": saved["version"], "at": at });
    let (status, answer) = server.api(&bearer, "POST", &path, Some(later)).await;
    assert!(status.is_success(), "{answer}");
    let noop = again.ok("NOOP").await;
    assert!(noop.contains(&"* VANISHED 1".to_owned()), "{noop:#?}");
    assert_eq!(
        again.ok("STATUS Drafts (MESSAGES)").await,
        ["* STATUS \"Drafts\" (MESSAGES 0)"]
    );
}

#[tokio::test]
async fn mail_apps_move_copy_and_delete_by_mails_rules() {
    let world = World::new();
    let mut server = common::start_in(&world).await;
    let sam = server.sam;
    let lunch = server.deliver(sam, &message("Lunch", 1, "Noodles?")).await;
    let trip = server.deliver(sam, &message("Trip", 2, "Mountains.")).await;
    let news = server.deliver(sam, &message("News", 3, "Weekly.")).await;
    let old = server.deliver(sam, &message("Old", 4, "Last year.")).await;
    let archive = server.store.mailbox(sam, Role::Archive).await.unwrap();
    let trash = server.store.mailbox(sam, Role::Trash).await.unwrap();
    let inbox = server.store.mailbox(sam, Role::Inbox).await.unwrap();
    server
        .store
        .arrange(sam, &[old], &[archive], &[])
        .await
        .unwrap();
    server.restart().await;
    server.settle().await;
    let password = mail_password(&server).await;
    let in_boxes = async |id| server.store.message(sam, id).await.unwrap().mailboxes;

    let mut app = App::connect(&world, "192.168.1.20", true).await;
    let signed = app.ok(&format!("LOGIN sam {password}")).await;
    let capabilities = app.ok("CAPABILITY").await;
    assert!(
        capabilities[0].contains(" MOVE") && capabilities[0].contains(" UIDPLUS"),
        "{signed:#?} {capabilities:#?}"
    );

    // A new folder is a label on the web, and none goes inside Mail's own.
    app.ok("CREATE Work").await;
    let work = server
        .store
        .mailboxes(sam)
        .await
        .unwrap()
        .into_iter()
        .find(|mailbox| mailbox.name == "Work")
        .unwrap()
        .id;
    let (_, done) = app.command("CREATE Work").await;
    assert!(done.starts_with("NO [ALREADYEXISTS]"), "{done}");
    let (_, done) = app.command("CREATE Trash/Old").await;
    assert!(done.starts_with("NO [CANNOT]"), "{done}");
    let listed = app.ok("LIST \"\" \"*\"").await;
    assert!(
        listed.contains(&"* LIST (\\NoInferiors \\Trash) \"/\" \"Trash\"".to_owned()),
        "{listed:#?}"
    );

    // Copying adds a label.
    app.ok("SELECT INBOX").await;
    let (_, done) = app.command("UID COPY 1 Work").await;
    assert!(
        done.starts_with("OK [COPYUID ") && done.ends_with(" 1 1] Copied"),
        "{done}"
    );
    assert_eq!(in_boxes(lunch).await, [inbox, work].into());

    // Moving takes a message out of one folder and into the other, and the
    // app hears it leave at once.
    let moved = app.ok("UID MOVE 2 Work").await;
    assert!(
        moved
            .iter()
            .any(|line| line.starts_with("* OK [COPYUID ") && line.ends_with(" 2 2] Moved")),
        "{moved:#?}"
    );
    assert!(moved.contains(&"* 2 EXPUNGE".to_owned()), "{moved:#?}");
    assert_eq!(in_boxes(trip).await, [work].into());

    // Into Trash does what Trash does on the web: out of everything else.
    let moved = app.ok("UID MOVE 1 Trash").await;
    assert!(moved.contains(&"* 1 EXPUNGE".to_owned()), "{moved:#?}");
    assert_eq!(in_boxes(lunch).await, [trash].into());

    // Deleting elsewhere takes a message out of that folder only. With
    // nowhere else to be, it's archived.
    let stored = app.ok("STORE 1 +FLAGS (\\Deleted)").await;
    assert_eq!(stored, ["* 1 FETCH (FLAGS (\\Deleted))"]);
    let status = app.ok("STATUS INBOX (MESSAGES DELETED)").await;
    assert_eq!(status, ["* STATUS \"INBOX\" (MESSAGES 1 DELETED 1)"]);
    let expunged = app.ok("EXPUNGE").await;
    assert!(
        expunged.contains(&"* 1 EXPUNGE".to_owned()),
        "{expunged:#?}"
    );
    assert_eq!(in_boxes(news).await, [archive].into());

    // In Archive, with nowhere else to be, it goes to Trash.
    app.ok("SELECT Archive").await;
    app.ok("STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    let expunged = app.ok("EXPUNGE").await;
    assert_eq!(expunged, ["* 2 EXPUNGE", "* 1 EXPUNGE"]);
    assert_eq!(in_boxes(old).await, [trash].into());
    assert_eq!(in_boxes(news).await, [trash].into());

    // In Trash, deleting is for good: UID EXPUNGE only what it names, and
    // CLOSE the rest without a word.
    app.ok("SELECT Trash").await;
    app.ok("UID STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    let expunged = app.ok("UID EXPUNGE 1").await;
    assert_eq!(expunged, ["* 1 EXPUNGE"]);
    assert!(matches!(
        server.store.message(sam, lunch).await,
        Err(Error::NotFound)
    ));
    assert!(server.store.message(sam, old).await.is_ok());
    assert_eq!(app.ok("CLOSE").await, Vec::<String>::new());
    for gone in [old, news] {
        assert!(matches!(
            server.store.message(sam, gone).await,
            Err(Error::NotFound)
        ));
    }

    // Folders rename and delete as labels do, once nothing's inside.
    app.ok("RENAME Work Projects").await;
    app.ok("CREATE Projects/2026/").await;
    let (_, done) = app.command("DELETE Projects").await;
    assert!(done.starts_with("NO [INUSE]"), "{done}");
    app.ok("DELETE Projects/2026").await;
    app.ok("DELETE Projects").await;
    assert_eq!(in_boxes(trip).await, [archive].into());
    assert!(
        server
            .store
            .mailboxes(sam)
            .await
            .unwrap()
            .iter()
            .all(|mailbox| mailbox.role.is_some())
    );
    for refused in ["DELETE INBOX", "RENAME Sent Gone", "DELETE Trash"] {
        let (_, done) = app.command(refused).await;
        assert!(done.starts_with("NO [CANNOT]"), "{refused}: {done}");
    }
    app.ok("SELECT Archive").await;
    let (_, done) = app.command("UID MOVE 1:* Snoozed").await;
    assert!(done.starts_with("NO [CANNOT]"), "{done}");
}

#[tokio::test]
async fn mail_apps_save_drafts_both_ways_and_one_sent_copy() {
    let world = World::new();
    let server = common::start_in(&world).await;
    let sam = server.sam;
    let password = mail_password(&server).await;
    let bearer = server.sign_in(sam).await;
    let mut app = App::connect(&world, "192.168.1.20", true).await;
    app.ok(&format!("LOGIN sam {password}")).await;

    // An app's draft, with a file, shows in Drafts on the web.
    let draft = "From: Sam <sam@home.example.com>\r\nTo: Alex <alex@home.example.com>\r\n\
Subject: Plans\r\nMessage-ID: <d1@app.example>\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: multipart/related; boundary=\"r\"\r\n\r\n\
--r\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>See you soon. <img src=\"cid:map@app.example\" alt=\"Map\"></p>\r\n\
--r\r\nContent-Type: image/png; name=\"map.png\"\r\nContent-ID: <map@app.example>\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==\r\n--r--\r\n\
--b\r\nContent-Type: application/pdf; name=\"plan.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--b--\r\n";
    app.send(&format!(
        "a1 APPEND Drafts (\\Draft \\Seen) {{{}}}\r\n",
        draft.len()
    ))
    .await;
    assert_eq!(app.line().await, "+ Ready\r\n");
    app.send(&format!("{draft}\r\n")).await;
    let done = app.line().await;
    assert!(done.starts_with("a1 OK [APPENDUID "), "{done}");
    server.settle().await;
    let (status, list) = server
        .api(&bearer, "GET", "/conversations?in=drafts", None)
        .await;
    assert!(status.is_success(), "{list}");
    let thread = list["conversations"][0]["id"].as_str().unwrap().to_owned();
    let (status, conversation) = server
        .api(
            &bearer,
            "GET",
            &format!("/conversations/{thread}?in=drafts"),
            None,
        )
        .await;
    assert!(status.is_success(), "{conversation}");
    let theirs = &conversation["messages"][0];
    assert_eq!(theirs["draft"], true, "{conversation}");
    let theirs = theirs["id"].as_str().unwrap().to_owned();

    // Opening it on the web makes a draft of Mail's own in its place, in
    // the same conversation.
    let (status, ours) = server
        .api(&bearer, "GET", &format!("/drafts/{theirs}"), None)
        .await;
    assert!(status.is_success(), "{ours}");
    assert_ne!(ours["id"], theirs.as_str());
    assert_eq!(ours["conversation"], thread.as_str(), "{ours}");
    assert_eq!(ours["subject"], "Plans");
    assert_eq!(ours["to"][0]["address"], "alex@home.example.com");
    assert!(
        ours["text"].as_str().unwrap().contains("See you soon."),
        "{ours}"
    );
    // The picture shows where it did, and the file comes along.
    let files = ours["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{ours}");
    let picture = files.iter().find(|file| file["inline"] == true).unwrap();
    assert_eq!(picture["name"], "map.png", "{ours}");
    let shown = format!(
        "cid:f{}.{}@accordion",
        picture["number"],
        ours["id"].as_str().unwrap().replace('-', "")
    );
    assert!(ours["html"].as_str().unwrap().contains(&shown), "{ours}");
    assert!(
        files.iter().any(|file| file["name"] == "plan.pdf"),
        "{ours}"
    );
    let theirs: accordion_types::MessageId = theirs.parse().unwrap();
    assert!(matches!(
        server.store.message(sam, theirs).await,
        Err(Error::NotFound)
    ));

    // The app sees Mail's draft in its place, and deleting it there
    // deletes it for good.
    let opened = app.ok("SELECT Drafts").await;
    assert!(opened.contains(&"* 1 EXISTS".to_owned()), "{opened:#?}");
    app.ok("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    app.ok("EXPUNGE").await;
    let path = format!("/drafts/{}", ours["id"].as_str().unwrap());
    let (status, _) = server.api(&bearer, "GET", &path, None).await;
    assert!(status.is_client_error(), "{status}");

    // A copy an app saves to Sent of what Mail sent is dropped.
    let written = json!({ "to": [{ "name": null, "address": "alex@home.example.com" }], "subject": "Tickets", "html": "<div>Got them.</div>", "text": "Got them." });
    let (status, saved) = server.api(&bearer, "POST", "/drafts", Some(written)).await;
    assert!(status.is_success(), "{saved}");
    let path = format!("/drafts/{}/send", saved["id"].as_str().unwrap());
    let send = json!({ "version": saved["version"] });
    let (status, answer) = server.api(&bearer, "POST", &path, Some(send)).await;
    assert!(status.is_success(), "{answer}");
    server.settle().await;
    let sent_box = server.store.mailbox(sam, Role::Sent).await.unwrap();
    let sent = server.store.messages(sam, sent_box, 10).await.unwrap();
    assert_eq!(sent.len(), 1);
    let (_, read) = server.read(sam, sent[0].id).await;
    let message_id = read.message_id.unwrap();
    let copy = format!(
        "From: {SAM}\r\nTo: alex@home.example.com\r\nSubject: Tickets\r\nMessage-ID: <{message_id}>\r\n\r\nGot them.\r\n"
    );
    app.send(&format!(
        "a2 APPEND Sent (\\Seen) {{{}+}}\r\n{copy}\r\n",
        copy.len()
    ))
    .await;
    let done = app.line().await;
    assert!(
        done.starts_with("a2 OK [APPENDUID ") && done.contains(" 1] Saved"),
        "{done}"
    );
    assert_eq!(
        app.ok("STATUS Sent (MESSAGES)").await,
        ["* STATUS \"Sent\" (MESSAGES 1)"]
    );
    // Anything else saved to Sent is kept.
    let other = message("Elsewhere", 9, "Sent another way.");
    app.send(&format!(
        "a3 APPEND Sent {{{}+}}\r\n{other}\r\n",
        other.len()
    ))
    .await;
    let done = app.line().await;
    assert!(done.starts_with("a3 OK [APPENDUID "), "{done}");
    assert_eq!(
        app.ok("STATUS Sent (MESSAGES)").await,
        ["* STATUS \"Sent\" (MESSAGES 2)"]
    );
    let (_, done) = app.command("APPEND Nowhere {5+}\r\nHello").await;
    assert!(done.starts_with("NO [TRYCREATE]"), "{done}");
}

fn base64(text: &str) -> String {
    use base64ct::Encoding;
    base64ct::Base64::encode_string(text.as_bytes())
}

/// For trying a real mail app: serves Sam's mail, with a few messages, at
/// 127.0.0.1:9993, and takes mail to send at 127.0.0.1:9465, both without
/// encryption, which only this computer may sign in over, for ten minutes.
/// Prints the password.
///
/// `cargo test --test apps -- --ignored --nocapture serve_for_a_real_mail_app`
#[tokio::test]
#[ignore]
async fn serve_for_a_real_mail_app() {
    let world = World::new();
    let mut server = common::start_in(&world).await;
    let sam = server.sam;
    server
        .deliver(
            sam,
            &message("Lunch on Friday", 1, "Shall we try the noodle place?"),
        )
        .await;
    let attachment = "From: Alex <alex@home.example.com>\r\nTo: sam@home.example.com\r\nSubject: Invoice 42\r\n\
Message-ID: <2@home.example.com>\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHere it is.\r\n\
--b\r\nContent-Type: application/pdf; name=\"invoice.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--b--\r\n";
    let invoice = server.deliver(sam, attachment).await;
    let label = server.store.make_label(sam, "Work/Invoices").await.unwrap();
    server
        .store
        .arrange(sam, &[invoice], &[label], &[])
        .await
        .unwrap();
    server.restart().await;
    server.settle().await;
    println!("username sam, password {}", mail_password(&server).await);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:9993")
        .await
        .unwrap();
    let sending = tokio::net::TcpListener::bind("127.0.0.1:9465")
        .await
        .unwrap();
    let serving = async {
        loop {
            let (mut app, inside) = tokio::select! {
                Ok((app, _)) = listener.accept() => (app, world.visit("127.0.0.1", false).await),
                Ok((app, _)) = sending.accept() => (app, world.submit("127.0.0.1", false).await),
            };
            let mut inside = inside;
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut app, &mut inside).await;
            });
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(600), serving).await;
}
