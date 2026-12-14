//! Writing a message as it's sent: its headers, its text both as a page
//! and plain, the pictures in it, and its attachments.

use std::time::{SystemTime, UNIX_EPOCH};

use mail_builder::MessageBuilder;
use mail_builder::headers::address::Address;
use mail_builder::headers::content_type::ContentType;
use mail_builder::headers::date::Date;
use mail_builder::headers::message_id::MessageId as MessageIds;
use mail_builder::headers::text::Text;
use mail_builder::mime::MimePart;

use crate::message::Person;

/// A message to write.
#[derive(Clone, Debug, Default)]
pub(crate) struct Letter {
    /// Its ID, without the angle brackets.
    pub id: String,
    pub from: Person,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    pub bcc: Vec<Person>,
    pub subject: String,
    /// The IDs of the messages it answers, oldest first.
    pub answers: Vec<String>,
    /// What's inside the page's body. Empty for one that's only plain.
    pub html: String,
    pub text: String,
    /// Pictures the page shows, by their content IDs.
    pub pictures: Vec<File>,
    pub attachments: Vec<File>,
    /// Whether a program wrote it, so others don't answer it by
    /// themselves.
    pub automatic: bool,
}

/// A file in a message.
#[derive(Clone, Debug)]
pub(crate) struct File {
    pub name: String,
    pub content_type: String,
    pub content_id: String,
    pub contents: Vec<u8>,
}

impl Letter {
    /// The message, ready to keep and to send.
    pub(crate) fn write(self) -> Vec<u8> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut message = MessageBuilder::new()
            .from(address(&self.from))
            .date(Date::new(i64::try_from(now).unwrap_or_default()))
            .message_id(self.id.as_str())
            .subject(Text::new(self.subject.as_str()));
        for (name, people) in [("To", &self.to), ("Cc", &self.cc), ("Bcc", &self.bcc)] {
            if !people.is_empty() {
                let people: Vec<Address<'_>> = people.iter().map(address).collect();
                message = message.header(name, Address::new_list(people));
            }
        }
        if let Some(last) = self.answers.last() {
            message = message
                .in_reply_to(last.as_str())
                .references(MessageIds::new_list(
                    self.answers.iter().map(String::as_str),
                ));
        }
        if self.automatic {
            message = message.header("Auto-Submitted", Text::new("auto-generated"));
        }

        let text = MimePart::new("text/plain", self.text.as_str());
        let mut body = text;
        if !self.html.is_empty() {
            let page = format!("<!DOCTYPE html><html><body>{}</body></html>", self.html);
            let mut page = MimePart::new("text/html", page);
            if !self.pictures.is_empty() {
                let mut related = vec![page];
                related.extend(
                    self.pictures
                        .iter()
                        .map(|file| part(file, "inline").cid(file.content_id.as_str())),
                );
                page = MimePart::new("multipart/related", related);
            }
            body = MimePart::new("multipart/alternative", vec![body, page]);
        }
        if !self.attachments.is_empty() {
            let mut all = vec![body];
            all.extend(self.attachments.iter().map(|file| part(file, "attachment")));
            body = MimePart::new("multipart/mixed", all);
        }
        let mut out = Vec::new();
        message.body(body).serialize(&mut out);
        out
    }
}

fn address(person: &Person) -> Address<'_> {
    Address::new_address(person.name.as_deref(), person.address.as_str())
}

fn part<'a>(file: &'a File, shown: &'static str) -> MimePart<'a> {
    MimePart::new(
        ContentType::new(file.content_type.as_str()).attribute("name", file.name.as_str()),
        &file.contents[..],
    )
    .header(
        "Content-Disposition",
        ContentType::new(shown).attribute("filename", file.name.as_str()),
    )
}

/// A file's type as a message can carry it. A browser says what it likes,
/// and a message or several parts in one would be read as more of this one.
pub(crate) fn content_type(said: &str) -> String {
    let said = said
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let is_word = |word: &str| {
        !word.is_empty()
            && word.len() <= 100
            && word
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
    };
    match said.split_once('/') {
        Some((kind, rest))
            if is_word(kind) && is_word(rest) && !["multipart", "message"].contains(&kind) =>
        {
            said
        }
        _ => "application/octet-stream".to_owned(),
    }
}

/// The message without the header that names who got a blind copy, for
/// everyone who gets it.
pub(crate) fn without_bcc(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len());
    let mut rest = message;
    let mut leaving_out = false;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|b| *b == b'\n')
            .map_or(rest.len(), |at| at + 1);
        let (line, after) = rest.split_at(end);
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        // A long header goes on in lines that start with a space.
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            leaving_out = line
                .get(..4)
                .is_some_and(|name| name.eq_ignore_ascii_case(b"bcc:"));
        }
        if !leaving_out {
            out.extend_from_slice(line);
        }
        rest = after;
    }
    out.extend_from_slice(rest);
    out
}

/// `text` as HTML shows it.
pub(crate) fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\n' => out.push_str("<br>"),
            c => out.push(c),
        }
    }
    out
}

/// `text` as plain text quotes it.
pub(crate) fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 20);
    for line in text.trim_end().lines() {
        out.push('>');
        if !line.is_empty() && !line.starts_with('>') {
            out.push(' ');
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use mail_parser::MessageParser;

    use super::*;
    use crate::message::read;

    fn person(name: &str, address: &str) -> Person {
        Person {
            name: (!name.is_empty()).then(|| name.to_owned()),
            address: address.to_owned(),
        }
    }

    #[test]
    fn writes_what_it_reads_back() {
        let every_byte: Vec<u8> = (0..=255u8).cycle().take(3000).collect();
        let lines = b"one\ntwo\r\nthree\r \n.\nFrom here\n".to_vec();
        let bytes = Letter {
            id: "1@home.example.com".into(),
            from: person("Sam \"Sammy\" Lee", "sam@home.example.com"),
            to: vec![
                person("Kim, Café", "kim@home.example.com"),
                person("", "lee@home.example.com"),
            ],
            bcc: vec![person("Alex", "alex@home.example.com")],
            subject: "Re: Café\r\nBcc: eve@example.com".into(),
            answers: vec!["a@x".into(), "b@x".into()],
            html: "<div>Hi <b>both</b> <img src=\"cid:f1.x@accordion\"></div>".into(),
            text: "Hi both\n".into(),
            pictures: vec![File {
                name: "dot.png".into(),
                content_type: "image/png".into(),
                content_id: "f1.x@accordion".into(),
                contents: every_byte.clone(),
            }],
            attachments: vec![File {
                name: "Café \"menu\".txt".into(),
                content_type: "text/plain".into(),
                content_id: "f2.x@accordion".into(),
                contents: lines.clone(),
            }],
            ..Letter::default()
        }
        .write();

        let found = read(&bytes).unwrap();
        assert_eq!(found.message_id.as_deref(), Some("1@home.example.com"));
        assert_eq!(found.replies_to, ["a@x", "b@x"]);
        assert_eq!(
            found.from[0],
            person("Sam \"Sammy\" Lee", "sam@home.example.com")
        );
        assert_eq!(found.to.len(), 2);
        assert_eq!(found.to[0], person("Kim, Café", "kim@home.example.com"));
        assert_eq!(found.to[1], person("", "lee@home.example.com"));
        // The subject's line break can't start a header of its own.
        assert_eq!(found.bcc, [person("Alex", "alex@home.example.com")]);
        assert_eq!(found.preview, "Hi both");
        let files: Vec<_> = found
            .attachments
            .iter()
            .map(|file| (file.name.as_deref().unwrap(), file.shown))
            .collect();
        assert_eq!(files, [("dot.png", true), ("Café \"menu\".txt", false)]);
        let message = MessageParser::default().parse(&bytes[..]).unwrap();
        let contents = |at: usize| {
            let part = message.part(found.attachments[at].part).unwrap();
            part.decoded().into_owned()
        };
        assert_eq!(contents(0), every_byte);
        assert_eq!(contents(1), lines);

        let sent = read(&without_bcc(&bytes)).unwrap();
        assert_eq!(sent.bcc, []);
        assert_eq!(
            sent,
            crate::message::Read {
                bcc: vec![],
                ..found
            }
        );
    }

    #[test]
    fn leaves_out_a_long_blind_copy_and_nothing_else() {
        let message =
            b"To: a@x\r\nBCC: b@x,\r\n c@x,\r\n\td@x\r\nSubject: Hi\r\n\r\nBcc: stays\r\n x\r\n";
        assert_eq!(
            without_bcc(message),
            b"To: a@x\r\nSubject: Hi\r\n\r\nBcc: stays\r\n x\r\n"
        );
    }

    #[test]
    fn takes_only_types_a_message_can_carry() {
        for (said, kept) in [
            ("image/PNG", "image/png"),
            ("text/plain; charset=utf-8", "text/plain"),
            ("", "application/octet-stream"),
            ("multipart/mixed", "application/octet-stream"),
            ("message/rfc822", "application/octet-stream"),
            ("text/a\r\nX: y", "application/octet-stream"),
        ] {
            assert_eq!(content_type(said), kept);
        }
    }

    #[test]
    fn quotes_plain_text() {
        assert_eq!(
            quoted("Hi\n\n> Before\nBye\n\n"),
            "> Hi\n>\n>> Before\n> Bye\n"
        );
    }
}
