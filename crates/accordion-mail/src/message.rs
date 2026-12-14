//! Reading a message: who it's from and to, its subject, what it replies
//! to, the start of its text, and its attachments.
//!
//! A message is whatever a stranger chose to send, so it's read in the
//! sandbox (decision 1), by the server's own program answering [`COMMAND`].
//! The server takes only [`Read`] back, and shortens anything in it that's
//! longer than mail needs, in case the reader itself was taken over.

use std::io::{Read as _, Write as _};

use mail_parser::{AddressList, Message, MessageParser, PartKind, TextList};
use serde::{Deserialize, Serialize};

use crate::show::shown_ids;

/// The command the server's program answers, with the message on standard
/// input.
pub const COMMAND: &str = "mail-read";

/// The version of what reads messages. Raise it when it finds something it
/// didn't before, and every message is read again.
pub const READER: u32 = 2;

/// The largest message Mail keeps. Most servers stop at 25 to 50 MB.
pub const MAX_MESSAGE: u64 = 64 * 1024 * 1024;

/// The longest subject, name, or address kept, in characters. The message
/// itself always keeps the whole of it.
const MAX_TEXT: usize = 1000;
/// The longest start of the text, for lists.
pub(crate) const MAX_PREVIEW: usize = 200;
/// The most people kept from one header, and the most attachments.
const MAX_LISTED: usize = 1000;
/// How many messages up the thread are followed. The last ones are the
/// nearest.
const MAX_REFERENCES: usize = 100;

/// What a message says about itself. Any of it can be missing or untrue:
/// the sender wrote it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Read {
    /// The ID the sender gave it, without the angle brackets.
    pub message_id: Option<String>,
    /// The IDs of the messages it replies to, oldest first.
    pub replies_to: Vec<String>,
    pub subject: String,
    /// The subject without `Re:`, `Fwd:`, and the like in any language,
    /// for finding its thread.
    pub thread_subject: String,
    /// When the sender says they sent it, in seconds since 1970.
    pub sent_at: Option<i64>,
    pub from: Vec<Person>,
    /// Where replies go, when it isn't `from`.
    pub reply_to: Vec<Person>,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    pub bcc: Vec<Person>,
    /// The start of its text, on one line.
    pub preview: String,
    pub attachments: Vec<Attachment>,
}

/// Someone a message names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    pub name: Option<String>,
    pub address: String,
}

/// A file in a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    /// Which part of the message it is, counted as the reader counts them.
    pub part: u32,
    pub name: Option<String>,
    /// Such as `image/jpeg`, as the sender says.
    pub content_type: String,
    pub size: u64,
    /// The ID the message's own text shows it by, such as a picture in it.
    pub content_id: Option<String>,
    /// Whether the text shows it, so it needn't be listed under the
    /// message.
    #[serde(default)]
    pub shown: bool,
}

/// Reads a message. `None` if it's too broken to read at all.
pub fn read(contents: &[u8]) -> Option<Read> {
    let message = MessageParser::default().parse(contents)?;
    let subject = message.subject().unwrap_or_default().trim().to_owned();
    let mut replies_to = texts(message.references());
    for id in texts(message.in_reply_to()) {
        if !replies_to.contains(&id) {
            replies_to.push(id);
        }
    }
    Some(
        Read {
            message_id: message.message_id().map(str::to_owned),
            replies_to,
            thread_subject: message.thread_name().unwrap_or_default().trim().to_owned(),
            subject,
            sent_at: message
                .date()
                .filter(|date| date.is_valid())
                .map(|date| date.to_timestamp()),
            from: people(message.from()),
            reply_to: people(message.reply_to()),
            to: people(message.to()),
            cc: people(message.cc()),
            bcc: people(message.bcc()),
            preview: preview(&message),
            attachments: attachments(&message),
        }
        .shortened(),
    )
}

/// The start of what the sender wrote themselves, without what they reply
/// to, as far as plain text tells the two apart.
fn preview(message: &Message<'_>) -> String {
    let own = message
        .text_body()
        .next()
        .filter(|part| matches!(part.kind(), PartKind::Text))
        .and_then(|part| {
            let text = part.text()?;
            let mut kept = String::new();
            let mut lines = text.lines().peekable();
            while let Some(line) = lines.next() {
                let quoted_next = lines.peek().is_some_and(|next| next.starts_with('>'));
                let introduces = quoted_next && line.trim_end().ends_with(':');
                if !line.starts_with('>') && !introduces {
                    kept.push_str(line);
                    kept.push(' ');
                }
                if kept.len() > MAX_PREVIEW * 8 {
                    break;
                }
            }
            let kept = one_line(&kept);
            (!kept.is_empty()).then(|| kept.chars().take(MAX_PREVIEW).collect())
        });
    own.unwrap_or_else(|| {
        message
            .body_preview(MAX_PREVIEW)
            .map(|preview| one_line(&preview))
            .unwrap_or_default()
    })
}

fn attachments(message: &Message<'_>) -> Vec<Attachment> {
    let shown = shown_ids(message);
    message
        .attachments()
        .take(MAX_LISTED)
        .map(|part| Attachment {
            part: part.id(),
            name: part.attachment_name().map(str::to_owned),
            content_type: match part.content_type() {
                Some(kind) => format!(
                    "{}/{}",
                    kind.ctype(),
                    kind.subtype().unwrap_or("octet-stream")
                )
                .to_ascii_lowercase(),
                None => "application/octet-stream".to_owned(),
            },
            size: part.decoded_len() as u64,
            content_id: part.content_id().map(str::to_owned),
            shown: part
                .content_id()
                .is_some_and(|id| shown.iter().any(|shown| shown == id)),
        })
        .collect()
}

fn texts(list: Option<TextList<'_>>) -> Vec<String> {
    let mut texts: Vec<String> = Vec::new();
    for text in list.iter().flat_map(TextList::iter) {
        if !texts.iter().any(|known| known == text) {
            texts.push(text.to_owned());
        }
    }
    texts
}

fn people(list: Option<AddressList<'_>>) -> Vec<Person> {
    list.iter()
        .flat_map(AddressList::mailboxes)
        .take(MAX_LISTED)
        .filter_map(|mailbox| {
            Some(Person {
                name: mailbox.name().map(one_line).filter(|name| !name.is_empty()),
                address: one_line(mailbox.address()?),
            })
        })
        .collect()
}

/// `text` on one line, with each run of spaces and line breaks as one
/// space, and without characters that can't be seen.
pub(crate) fn one_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for word in text.split(|c: char| c.is_whitespace() || c.is_control()) {
        if word.is_empty() {
            continue;
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    line
}

impl Read {
    /// Cuts anything longer than mail needs. The server does this again to
    /// what the sandbox gives back.
    pub fn shortened(mut self) -> Self {
        let from = self.replies_to.len().saturating_sub(MAX_REFERENCES);
        self.replies_to.drain(..from);
        for text in self
            .message_id
            .iter_mut()
            .chain(&mut self.replies_to)
            .chain([
                &mut self.subject,
                &mut self.thread_subject,
                &mut self.preview,
            ])
        {
            shorten(text);
        }
        self.subject = one_line(&self.subject);
        self.thread_subject = one_line(&self.thread_subject);
        for people in [
            &mut self.from,
            &mut self.reply_to,
            &mut self.to,
            &mut self.cc,
            &mut self.bcc,
        ] {
            people.truncate(MAX_LISTED);
            for person in people {
                shorten(&mut person.address);
                person.name.iter_mut().for_each(shorten);
            }
        }
        self.attachments.truncate(MAX_LISTED);
        for attachment in &mut self.attachments {
            shorten(&mut attachment.content_type);
            attachment.name.iter_mut().for_each(shorten);
            attachment.content_id.iter_mut().for_each(shorten);
        }
        self
    }
}

fn shorten(text: &mut String) {
    if let Some((end, _)) = text.char_indices().nth(MAX_TEXT) {
        text.truncate(end);
    }
}

/// Answers [`COMMAND`]: reads the message on standard input, and writes
/// what it says as JSON. Returns the exit code.
pub fn main() -> i32 {
    answer(|contents| {
        let read = read(contents).ok_or("it isn't a message")?;
        Ok(serde_json::to_vec(&read).expect("what a message says is JSON"))
    })
}

/// The command that writes one file in a message, named by the number its
/// [`Attachment::part`] gives.
pub const PART_COMMAND: &str = "mail-part";

/// Answers [`PART_COMMAND`]: writes one part of the message on standard
/// input, decoded. Returns the exit code.
pub fn part_main(mut args: impl Iterator<Item = std::ffi::OsString>) -> i32 {
    let number = args.next().and_then(|arg| arg.to_str()?.parse().ok());
    answer(|contents| {
        let message = MessageParser::default().parse(contents);
        number
            .zip(message.as_ref())
            .and_then(|(number, message)| Some(message.part(number)?.decoded().into_owned()))
            .ok_or("the message has no such part")
    })
}

/// Reads the message on standard input, and writes what `with` makes of it.
/// Returns the exit code.
pub(crate) fn answer(with: impl FnOnce(&[u8]) -> Result<Vec<u8>, &'static str>) -> i32 {
    let mut contents = Vec::new();
    if let Err(err) = std::io::stdin()
        .take(MAX_MESSAGE)
        .read_to_end(&mut contents)
    {
        eprintln!("couldn't read the message: {err}");
        return 1;
    }
    let answer = match with(&contents) {
        Ok(answer) => answer,
        Err(why) => {
            eprintln!("{why}");
            return 1;
        }
    };
    match std::io::stdout().write_all(&answer) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("couldn't write the answer: {err}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_a_message_says() {
        let read = read(
            b"From: \"Sam  Lee\" <sam@example.com>\r\n\
              To: Alex <alex@example.org>, kim@example.org\r\n\
              Subject: =?utf-8?Q?Re=3A_AW=3A_Caf=C3=A9_plans?=\r\n\
              Date: Sun, 13 Dec 2026 09:30:00 +0800\r\n\
              Message-ID: <3@example.com>\r\n\
              References: <1@example.org> <2@example.org>\r\n\
              In-Reply-To: <2@example.org>\r\n\
              Content-Type: multipart/mixed; boundary=b\r\n\r\n\
              --b\r\nContent-Type: text/html\r\n\r\n\
              <p>See you <b>there</b>,<br>\n Sam</p>\r\n\
              --b\r\nContent-Type: image/PNG; name=map.png\r\n\
              Content-Disposition: attachment\r\n\
              Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--\r\n",
        )
        .unwrap();
        assert_eq!(read.subject, "Re: AW: Café plans");
        assert_eq!(read.thread_subject, "Café plans");
        assert_eq!(read.message_id.as_deref(), Some("3@example.com"));
        assert_eq!(read.replies_to, ["1@example.org", "2@example.org"]);
        assert_eq!(read.sent_at, Some(1_797_125_400));
        assert_eq!(read.from[0].name.as_deref(), Some("Sam Lee"));
        assert_eq!(read.from[0].address, "sam@example.com");
        assert_eq!(read.to.len(), 2);
        assert_eq!(read.to[1].name, None);
        assert_eq!(read.preview, "See you there, Sam");
        assert_eq!(read.attachments.len(), 1);
        assert_eq!(read.attachments[0].name.as_deref(), Some("map.png"));
        assert_eq!(read.attachments[0].content_type, "image/png");
        assert_eq!(read.attachments[0].size, 5);
        assert!(!read.attachments[0].shown);
    }

    #[test]
    fn previews_what_the_sender_wrote() {
        for (text, preview) in [
            (
                "Yes!\r\n\r\nOn Sunday, Kim wrote:\r\n> Shall we?\r\n",
                "Yes!",
            ),
            ("> Shall we?\r\nYes!\r\n", "Yes!"),
            // Nothing of their own, so what's there.
            ("> Shall we?\r\n", "> Shall we?"),
        ] {
            let message = format!("Content-Type: text/plain\r\n\r\n{text}");
            assert_eq!(read(message.as_bytes()).unwrap().preview, preview);
        }
    }

    #[test]
    fn tells_pictures_in_the_text_from_attachments() {
        let read = read(
            b"Content-Type: multipart/related; boundary=b\r\n\r\n\
              --b\r\nContent-Type: text/html\r\n\r\n<img src='cid:a%40x'>\r\n\
              --b\r\nContent-Type: image/png\r\nContent-ID: <a@x>\r\n\r\na\r\n\
              --b\r\nContent-Type: image/png\r\nContent-ID: <b@x>\r\n\r\nb\r\n--b--\r\n",
        )
        .unwrap();
        let shown: Vec<bool> = read.attachments.iter().map(|file| file.shown).collect();
        assert_eq!(shown, [true, false]);
    }

    #[test]
    fn shortens_what_is_longer_than_mail_needs() {
        let read = Read {
            subject: "é".repeat(5000),
            replies_to: (0..500).map(|n| n.to_string()).collect(),
            to: vec![Person::default(); 5000],
            ..Read::default()
        }
        .shortened();
        assert_eq!(read.subject.chars().count(), MAX_TEXT);
        // The nearest messages up the thread are the ones that matter.
        assert_eq!(read.replies_to.len(), MAX_REFERENCES);
        assert_eq!(read.replies_to.last().unwrap(), "499");
        assert_eq!(read.to.len(), MAX_LISTED);
    }

    #[test]
    fn odd_messages_dont_stop_it() {
        for odd in [
            &b"just some words"[..],
            b"\r\n\r\n",
            b"Subject: \xff\xfe\r\nFrom: <<>>\r\n\r\n\x00\x01",
            b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n--x\r\n--x",
        ] {
            let _ = read(odd);
        }
    }
}
