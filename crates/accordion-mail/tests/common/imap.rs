//! A stand-in IMAP server, for accounts elsewhere: folders of messages,
//! with Gmail's extensions when it's Gmail.

use std::io;
use std::sync::{Arc, Mutex};

use base64ct::{Base64, Encoding};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_rustls::TlsAcceptor;

use super::world::{Cert, Post, World, server_config};

/// A message in a folder.
#[derive(Clone, Debug)]
pub struct Kept {
    pub uid: u32,
    /// Such as `\Seen`.
    pub flags: Vec<String>,
    pub bytes: Vec<u8>,
    /// Gmail's ID, conversation, and labels.
    pub gmail: Option<(u64, u64, Vec<String>)>,
}

#[derive(Clone, Debug)]
pub struct Box_ {
    pub name: String,
    pub flags: Vec<String>,
    pub uid_validity: u32,
    pub uid_next: u32,
    pub messages: Vec<Kept>,
}

pub struct Imap {
    pub host: String,
    pub username: String,
    pub password: String,
    pub gmail: bool,
    pub folders: Mutex<Vec<Box_>>,
    /// How many times someone signed in, and signed out again.
    pub sessions: Mutex<u32>,
    pub finished: Mutex<u32>,
}

impl Imap {
    pub fn new(host: &str, username: &str, password: &str, gmail: bool) -> Self {
        Self {
            host: host.to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            gmail,
            folders: Mutex::default(),
            sessions: Mutex::default(),
            finished: Mutex::default(),
        }
    }

    pub fn folder(&self, name: &str, flags: &[&str]) {
        self.folders.lock().unwrap().push(Box_ {
            name: name.to_owned(),
            flags: flags.iter().map(|flag| (*flag).to_owned()).collect(),
            uid_validity: 7,
            uid_next: 1,
            messages: Vec::new(),
        });
    }

    /// Adds a message to a folder, and returns its UID.
    pub fn put(&self, folder: &str, flags: &[&str], bytes: &str) -> u32 {
        self.put_gmail(folder, flags, bytes, None)
    }

    pub fn put_gmail(
        &self,
        folder: &str,
        flags: &[&str],
        bytes: &str,
        gmail: Option<(u64, u64, &[&str])>,
    ) -> u32 {
        let mut folders = self.folders.lock().unwrap();
        let found = folders.iter_mut().find(|one| one.name == folder).unwrap();
        let uid = found.uid_next;
        found.uid_next += 1;
        found.messages.push(Kept {
            uid,
            flags: flags.iter().map(|flag| (*flag).to_owned()).collect(),
            bytes: bytes.replace('\n', "\r\n").into_bytes(),
            gmail: gmail.map(|(id, thread, labels)| {
                (id, thread, labels.iter().map(|l| (*l).to_owned()).collect())
            }),
        });
        uid
    }

    pub fn messages(&self, folder: &str) -> Vec<Kept> {
        let folders = self.folders.lock().unwrap();
        folders
            .iter()
            .find(|one| one.name == folder)
            .map(|one| one.messages.clone())
            .unwrap_or_default()
    }

    /// Starts it at `address`, encrypted from the start, as on port 993.
    pub async fn serve(self, world: &World, address: &str) -> Arc<Self> {
        let listener = world.bind(&self.host.clone(), address).await;
        let imap = Arc::new(self);
        let serving = imap.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let imap = serving.clone();
                tokio::spawn(async move {
                    let _ = imap.answer(stream).await;
                });
            }
        });
        imap
    }

    async fn answer(&self, stream: tokio::net::TcpStream) -> io::Result<()> {
        let post = Post {
            cert: Cert::Valid(self.host.clone()),
            ..Post::default()
        };
        let (chain, key) = post.chain();
        let stream = TlsAcceptor::from(server_config(chain, key))
            .accept(stream)
            .await?;
        let mut talk: BufReader<Box<dyn Stream>> = BufReader::new(Box::new(stream));
        talk.write_all(b"* OK ready\r\n").await?;
        let mut signed_in = false;
        let mut open: Option<String> = None;
        loop {
            let mut line = String::new();
            if talk.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            let line = line.trim_end().to_owned();
            let (tag, rest) = line.split_once(' ').unwrap_or((&line, ""));
            let (command, args) = rest.split_once(' ').unwrap_or((rest, ""));
            let command = command.to_ascii_uppercase();
            let mut out = String::new();
            let mut bytes_out: Vec<u8> = Vec::new();
            let done = match command.as_str() {
                "CAPABILITY" => {
                    let gmail = if self.gmail { " X-GM-EXT-1" } else { "" };
                    out.push_str(&format!(
                        "* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR UIDPLUS{gmail}\r\n"
                    ));
                    "OK done".to_owned()
                }
                "AUTHENTICATE" => {
                    let given = args.strip_prefix("PLAIN ").unwrap_or_default();
                    let decoded = Base64::decode_vec(given).unwrap_or_default();
                    let parts: Vec<String> = decoded
                        .split(|byte| *byte == 0)
                        .map(|part| String::from_utf8_lossy(part).into_owned())
                        .collect();
                    if parts.len() == 3 && parts[1] == self.username && parts[2] == self.password {
                        signed_in = true;
                        *self.sessions.lock().unwrap() += 1;
                        "OK signed in".to_owned()
                    } else {
                        "NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)".to_owned()
                    }
                }
                "LOGOUT" => {
                    if signed_in {
                        *self.finished.lock().unwrap() += 1;
                    }
                    talk.write_all(format!("* BYE\r\n{tag} OK bye\r\n").as_bytes())
                        .await?;
                    return Ok(());
                }
                _ if !signed_in => "BAD sign in first".to_owned(),
                "LIST" => {
                    for folder in self.folders.lock().unwrap().iter() {
                        out.push_str(&format!(
                            "* LIST ({}) \"/\" \"{}\"\r\n",
                            folder.flags.join(" "),
                            folder.name
                        ));
                    }
                    "OK listed".to_owned()
                }
                "EXAMINE" => {
                    let name = args.trim_matches('"').to_owned();
                    let folders = self.folders.lock().unwrap();
                    match folders.iter().find(|one| one.name == name) {
                        Some(folder) => {
                            out.push_str(&format!(
                                "* {} EXISTS\r\n* OK [UIDVALIDITY {}] valid\r\n\
                                 * OK [UIDNEXT {}] next\r\n",
                                folder.messages.len(),
                                folder.uid_validity,
                                folder.uid_next
                            ));
                            open = Some(name);
                            "OK [READ-ONLY] examined".to_owned()
                        }
                        None => "NO no such folder".to_owned(),
                    }
                }
                "UID" => {
                    let (what, rest) = args.split_once(' ').unwrap_or((args, ""));
                    let folders = self.folders.lock().unwrap();
                    let folder = folders
                        .iter()
                        .find(|one| Some(&one.name) == open.as_ref())
                        .unwrap();
                    let newest = folder.messages.iter().map(|m| m.uid).max().unwrap_or(0);
                    match what.to_ascii_uppercase().as_str() {
                        "SEARCH" => {
                            let set = rest.strip_prefix("UID ").unwrap();
                            let uids: Vec<String> = folder
                                .messages
                                .iter()
                                .filter(|m| in_set(set, m.uid, newest))
                                .map(|m| m.uid.to_string())
                                .collect();
                            out.push_str(
                                &format!("* SEARCH {}\r\n", uids.join(" ")).replace(" \r", "\r"),
                            );
                            "OK searched".to_owned()
                        }
                        "FETCH" => {
                            let (set, items) = rest.split_once(' ').unwrap();
                            for (number, message) in folder.messages.iter().enumerate() {
                                if !in_set(set, message.uid, newest) {
                                    continue;
                                }
                                let mut head =
                                    format!("* {} FETCH (UID {}", number + 1, message.uid);
                                let body: Vec<u8>;
                                if items.contains("BODY.PEEK[]") {
                                    body = message.bytes.clone();
                                    head.push_str(&format!(" BODY[] {{{}}}\r\n", body.len()));
                                } else {
                                    head.push_str(&format!(
                                        " FLAGS ({}) INTERNALDATE \"17-Jul-2026 02:44:25 +0000\" \
                                         RFC822.SIZE {}",
                                        message.flags.join(" "),
                                        message.bytes.len()
                                    ));
                                    if let Some((id, thread, labels)) = &message.gmail
                                        && items.contains("X-GM-MSGID")
                                    {
                                        let labels: Vec<String> = labels
                                            .iter()
                                            .map(|label| match label.starts_with('\\') {
                                                true => label.clone(),
                                                false => format!("\"{label}\""),
                                            })
                                            .collect();
                                        head.push_str(&format!(
                                            " X-GM-MSGID {id} X-GM-THRID {thread} \
                                             X-GM-LABELS ({})",
                                            labels.join(" ")
                                        ));
                                    }
                                    let text = String::from_utf8_lossy(&message.bytes);
                                    let id_line = text
                                        .lines()
                                        .find(|line| line.to_lowercase().starts_with("message-id:"))
                                        .map(|line| format!("{line}\r\n"))
                                        .unwrap_or_default();
                                    body = format!("{id_line}\r\n").into_bytes();
                                    head.push_str(&format!(
                                        " BODY[HEADER.FIELDS (MESSAGE-ID)] {{{}}}\r\n",
                                        body.len()
                                    ));
                                }
                                bytes_out.extend_from_slice(head.as_bytes());
                                bytes_out.extend_from_slice(&body);
                                bytes_out.extend_from_slice(b")\r\n");
                            }
                            "OK fetched".to_owned()
                        }
                        _ => "BAD what".to_owned(),
                    }
                }
                "APPEND" => {
                    // APPEND "name" (\Seen) {n}
                    let name = args.split('"').nth(1).unwrap().to_owned();
                    let size: usize = args
                        .rsplit_once('{')
                        .unwrap()
                        .1
                        .trim_end_matches('}')
                        .parse()
                        .unwrap();
                    talk.write_all(b"+ go ahead\r\n").await?;
                    let mut bytes = vec![0; size];
                    talk.read_exact(&mut bytes).await?;
                    let mut end = String::new();
                    talk.read_line(&mut end).await?;
                    let mut folders = self.folders.lock().unwrap();
                    let folder = folders.iter_mut().find(|one| one.name == name).unwrap();
                    let uid = folder.uid_next;
                    folder.uid_next += 1;
                    folder.messages.push(Kept {
                        uid,
                        flags: vec!["\\Seen".to_owned()],
                        bytes,
                        gmail: None,
                    });
                    format!("OK [APPENDUID {} {uid}] appended", folder.uid_validity)
                }
                _ => "BAD what".to_owned(),
            };
            talk.write_all(out.as_bytes()).await?;
            talk.write_all(&bytes_out).await?;
            talk.write_all(format!("{tag} {done}\r\n").as_bytes())
                .await?;
            talk.flush().await?;
        }
    }
}

/// Whether `uid` is in a set such as `1:4,7,9:*`.
fn in_set(set: &str, uid: u32, newest: u32) -> bool {
    let number = |text: &str| match text {
        "*" => newest,
        text => text.parse().unwrap(),
    };
    set.split(',').any(|part| match part.split_once(':') {
        Some((first, last)) => {
            let (a, b) = (number(first), number(last));
            (a.min(b)..=a.max(b)).contains(&uid)
        }
        None => number(part) == uid,
    })
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
