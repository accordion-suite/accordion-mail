//! Gmail's mail from Google Takeout (decision 44, step 4): one `.mbox` file
//! with every message, each carrying its labels and conversation in
//! Gmail's own headers.
//!
//! The file can be tens of gigabytes, so it stays in the archive
//! ([`Product::streams`]) and [`COMMAND`] reads it there, in the sandbox,
//! one message at a time. For each, it sends the server a [`Found`] and the
//! message itself through its standard input, a connection to the server,
//! which keeps them in batches ([`crate::importer`]).

use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::FromRawFd;

use accordion_core::takeout::{self, Planned, PlannedFile, Product, ProductFolder};
use mail_parser::MessageParser;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::message::{self, MAX_MESSAGE, Read as Details};
use crate::{spam, tabs};

/// The command the server's program answers, with the file's entry and
/// the export's parts as arguments, as core's import gives them.
pub const COMMAND: &str = "mail-mbox";

/// Takeout's product for Gmail.
pub const PRODUCT: &str = "mail";

/// What a file is to the item.
const ROLE: &str = "mbox";

/// The most labels kept from one message. Gmail's own limit is 10,000 for
/// a whole account, and a message rarely has more than a few.
const MAX_LABELS: usize = 100;

/// The most a [`Found`] can take as JSON.
pub(crate) const MAX_FOUND: usize = 1 << 20;

/// Gmail in Takeout: a folder with `.mbox` files, whatever the folder is
/// called in the account's language.
pub struct Gmail;

impl Product for Gmail {
    fn id(&self) -> &'static str {
        PRODUCT
    }

    fn wants(&self, _path: &str) -> bool {
        false
    }

    fn plan(&self, folder: &ProductFolder) -> Option<Vec<Planned>> {
        let items: Vec<Planned> = folder
            .entries
            .iter()
            .filter(|entry| !entry.folder && entry.path.to_lowercase().ends_with(".mbox"))
            .map(|entry| Planned {
                // A newer export's file differs, and what's in both is
                // passed over message by message.
                key: format!("{} {}", entry.path, entry.size),
                fields: json!({ "name": entry.path }),
                files: vec![PlannedFile {
                    role: ROLE.to_owned(),
                    entry: entry.id,
                }],
            })
            .collect();
        (!items.is_empty()).then_some(items)
    }

    fn streams(&self, role: &str) -> bool {
        role == ROLE
    }
}

/// What the reader found about one message, before the message itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Found {
    /// Gmail's ID for it, from the line before it, which tells it apart in
    /// later imports and when it's fetched from Gmail too.
    pub gmail_id: Option<String>,
    /// Gmail's ID for its conversation.
    pub thread: Option<String>,
    /// When Gmail got it, in seconds since 1970.
    pub received: Option<i64>,
    /// Its labels as Gmail names them, such as `Inbox` or `Work/Invoices`.
    pub labels: Vec<String>,
    /// What [`message::read`] found, or `None` if it couldn't be read.
    pub details: Option<Details>,
    /// How far through the file it ends, in bytes.
    pub offset: u64,
    /// It was larger than Mail keeps, so it isn't sent.
    pub too_large: bool,
    /// The first of its words, as the spam filter reads them, for teaching
    /// the inbox's sorter what Gmail's categories are like.
    #[serde(default)]
    pub words: Vec<u32>,
}

/// Reads the `.mbox` file and sends each message to the server.
pub fn main(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<OsString> = args.collect();
    // SAFETY: the sandbox gives the connection as standard input, and
    // nothing else here uses it.
    let server = unsafe { std::fs::File::from_raw_fd(0) };
    let mut server = io::BufWriter::new(server);
    let result = takeout::read_entry(&args, |file| {
        split(file, &mut |found, message| {
            send(&mut server, found, message).map_err(|err| err.to_string())
        })
    })
    .and_then(|()| server.flush().map_err(|err| err.to_string()));
    match result {
        Ok(()) => 0,
        // The server stopped reading, such as when it's stopping.
        Err(message) if message.contains("Broken pipe") => 0,
        Err(message) => {
            eprintln!("{message}");
            1
        }
    }
}

/// Writes one message: the [`Found`] as JSON and the message, each after
/// its length in four bytes.
fn send(to: &mut impl Write, found: &Found, message: &[u8]) -> io::Result<()> {
    let json = serde_json::to_vec(found)?;
    for part in [&json[..], message] {
        let length = u32::try_from(part.len()).map_err(io::Error::other)?;
        to.write_all(&length.to_be_bytes())?;
        to.write_all(part)?;
    }
    Ok(())
}

/// Reads what [`send`] wrote, or `None` at the end.
pub(crate) async fn receive(
    from: &mut (impl tokio::io::AsyncRead + Unpin),
) -> io::Result<Option<(Found, Vec<u8>)>> {
    use tokio::io::AsyncReadExt;
    let mut length = [0; 4];
    match from.read_exact(&mut length).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let json_length = u32::from_be_bytes(length) as usize;
    if json_length > MAX_FOUND {
        return Err(io::Error::other("the reader sent too much about a message"));
    }
    let mut json = vec![0; json_length];
    from.read_exact(&mut json).await?;
    let found: Found = serde_json::from_slice(&json).map_err(io::Error::other)?;
    from.read_exact(&mut length).await?;
    let message_length = u32::from_be_bytes(length) as u64;
    if message_length > MAX_MESSAGE {
        return Err(io::Error::other(
            "the reader sent a message that's too large",
        ));
    }
    let mut message = vec![0; message_length as usize];
    from.read_exact(&mut message).await?;
    Ok(Some((found, message)))
}

/// What [`split`] hands each message to.
pub(crate) type OnMessage<'a> = dyn FnMut(&Found, &[u8]) -> Result<(), String> + 'a;

/// Splits an `.mbox` file into messages and hands each to `found`, with
/// what Gmail says of it. A message starts with a line such as `From
/// 1781234567890123456@xxx Thu Jan 01 00:00:00 +0000 2026` after an empty
/// line, and lines in it that started with `From ` start with `>From `.
pub(crate) fn split(file: &mut dyn Read, found: &mut OnMessage<'_>) -> Result<(), String> {
    let mut reader = BufReader::with_capacity(1 << 20, file);
    let mut line = Vec::new();
    let mut offset = 0u64;
    let mut current: Option<Current> = None;
    let mut after_empty = true;
    loop {
        line.clear();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(|err| err.to_string())?;
        if read == 0 {
            break;
        }
        offset += read as u64;
        let bare = trim_end(&line);
        if after_empty && let Some(from) = from_line(bare) {
            if let Some(done) = current.take() {
                done.finish(offset - read as u64, found)?;
            }
            current = Some(Current::new(from));
            after_empty = false;
            continue;
        }
        after_empty = bare.is_empty();
        if let Some(current) = &mut current {
            // `>From ` that the file wrote for `From `.
            let line = match line.strip_prefix(b">") {
                Some(rest) if rest.starts_with(b"From ") => rest,
                _ => &line[..],
            };
            current.add(line);
        }
    }
    if let Some(done) = current {
        done.finish(offset, found)?;
    }
    Ok(())
}

/// The message being read.
struct Current {
    gmail_id: Option<String>,
    received: Option<i64>,
    message: Vec<u8>,
    too_large: bool,
}

impl Current {
    fn new(from: FromLine) -> Self {
        Self {
            gmail_id: from.id,
            received: from.date,
            message: Vec::new(),
            too_large: false,
        }
    }

    fn add(&mut self, line: &[u8]) {
        if self.too_large {
            return;
        }
        // The empty line before the next message isn't part of this one,
        // and is taken off at the end, so there's room for it here.
        if (self.message.len() + line.len()) as u64 > MAX_MESSAGE + 2 {
            self.too_large = true;
            self.message = Vec::new();
            return;
        }
        self.message.extend_from_slice(line);
    }

    fn finish(mut self, offset: u64, found: &mut OnMessage<'_>) -> Result<(), String> {
        // The empty line the file put between messages, if there's one.
        for (empty, ending) in [(&b"\r\n\r\n"[..], &b"\r\n"[..]), (b"\n\n", b"\n")] {
            if self.message.ends_with(empty) {
                self.message.truncate(self.message.len() - ending.len());
                break;
            }
        }
        if self.message.len() as u64 > MAX_MESSAGE {
            self.too_large = true;
        }
        if self.too_large {
            let about = Found {
                gmail_id: self.gmail_id,
                received: self.received,
                offset,
                too_large: true,
                ..Found::default()
            };
            return found(&about, &[]);
        }
        if self.message.iter().all(u8::is_ascii_whitespace) {
            return Ok(());
        }
        let (thread, labels) = gmail_headers(&self.message);
        let about = Found {
            gmail_id: self.gmail_id,
            thread,
            received: self.received,
            labels,
            details: message::read(&self.message),
            offset,
            too_large: false,
            words: {
                let mut words = spam::words(&self.message);
                words.truncate(tabs::WORDS);
                words
            },
        };
        found(&about, &self.message)
    }
}

/// What the line before a message says.
#[derive(Debug, PartialEq, Eq)]
struct FromLine {
    /// Gmail's message ID, the digits before `@xxx`.
    id: Option<String>,
    date: Option<i64>,
}

/// The line that starts a message, if `line` is one: `From `, the sender
/// or Gmail's ID, and a date ending in a year.
fn from_line(line: &[u8]) -> Option<FromLine> {
    let line = std::str::from_utf8(line.strip_prefix(b"From ")?).ok()?;
    let (who, date) = line.split_once(' ')?;
    let year = date.rsplit(' ').next()?;
    if who.is_empty() || year.len() != 4 || !year.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = who
        .strip_suffix("@xxx")
        .filter(|id| !id.is_empty() && id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_owned);
    Some(FromLine {
        id,
        date: date_of(date),
    })
}

/// A date as the line before a message has it, such as `Thu Jan 01
/// 00:00:00 +0000 2026`, in seconds since 1970.
fn date_of(date: &str) -> Option<i64> {
    let parts: Vec<&str> = date.split_whitespace().collect();
    let (month, day, time, zone, year) = match parts[..] {
        [_, month, day, time, zone, year] => (month, day, time, Some(zone), year),
        [_, month, day, time, year] => (month, day, time, None, year),
        _ => return None,
    };
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|name| name.eq_ignore_ascii_case(month))? as i64
        + 1;
    let day: i64 = day.parse().ok()?;
    let year: i64 = year.parse().ok()?;
    let mut clock = time.split(':').map(|part| part.parse::<i64>().ok());
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let offset = match zone {
        Some(zone) if zone.len() == 5 => {
            let sign = match zone.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let hours: i64 = zone[1..3].parse().ok()?;
            let minutes: i64 = zone[3..5].parse().ok()?;
            sign * (hours * 3600 + minutes * 60)
        }
        Some(_) => return None,
        None => 0,
    };
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

/// Days since 1970 for a date in the Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + of_era_days - 719_468
}

/// Gmail's conversation ID and labels, from its own headers.
fn gmail_headers(message: &[u8]) -> (Option<String>, Vec<String>) {
    let Some(parsed) = MessageParser::default().parse_headers(message) else {
        return (None, Vec::new());
    };
    let headers = parsed.headers();
    let thread = headers
        .value("X-GM-THRID")
        .and_then(|value| value.as_text())
        .map(str::trim)
        .filter(|id| !id.is_empty() && id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_owned);
    let labels = headers
        .value("X-Gmail-Labels")
        .and_then(|value| value.as_text())
        .map(labels)
        .unwrap_or_default();
    (thread, labels)
}

/// Gmail's labels from its header: separated by commas, with a label that
/// has one in its name in double quotes.
fn labels(header: &str) -> Vec<String> {
    let mut labels = Vec::new();
    let mut label = String::new();
    let mut quoted = false;
    let mut chars = header.chars();
    while let Some(char) = chars.next() {
        match char {
            '"' => quoted = !quoted,
            '\\' if quoted => label.extend(chars.next()),
            ',' if !quoted => labels.push(std::mem::take(&mut label)),
            char => label.push(char),
        }
    }
    labels.push(label);
    let mut kept: Vec<String> = Vec::new();
    for label in labels {
        let label = decoded(label.trim());
        let label = label.trim();
        if !label.is_empty() && !kept.iter().any(|known| known == label) {
            kept.push(label.to_owned());
        }
    }
    kept.truncate(MAX_LABELS);
    kept
}

/// A label with names in other scripts written as RFC 2047 encoded words,
/// such as `=?UTF-8?Q?Caf=C3=A9?=`, as it reads.
fn decoded(label: &str) -> String {
    if !label.contains("=?") {
        return label.to_owned();
    }
    let header = format!("Subject: {label}\r\n\r\n");
    MessageParser::default()
        .parse_headers(header.as_bytes())
        .and_then(|parsed| parsed.subject().map(str::to_owned))
        .unwrap_or_else(|| label.to_owned())
}

fn trim_end(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages(mbox: &[u8]) -> Vec<(Found, Vec<u8>)> {
        let mut all = Vec::new();
        split(&mut &mbox[..], &mut |found, message| {
            all.push((found.clone(), message.to_vec()));
            Ok(())
        })
        .unwrap();
        all
    }

    #[test]
    fn splits_gmails_mbox_and_reads_its_headers() {
        let mbox = b"From 1781234567890123456@xxx Thu Jan 01 00:00:00 +0000 2026\r\n\
X-GM-THRID: 1781234567890123000\r\n\
X-Gmail-Labels: Inbox,Unread,\"Trips, 2026\",Category Promotions,=?UTF-8?Q?Caf=C3=A9?=\r\n\
From: Kim <kim@example.com>\r\n\
Subject: Hello\r\n\
\r\n\
Hi there.\r\n\
>From the start.\r\n\
>>From kept as is.\r\n\
\r\n\
From 1781234567890123999@xxx Fri Jan 02 10:30:00 -0130 2026\r\n\
Subject: Second\r\n\
\r\n\
From what I see, this line isn't a new message.\r\n\
\r\n";
        let all = messages(mbox);
        assert_eq!(all.len(), 2, "{all:?}");
        let (first, contents) = &all[0];
        assert_eq!(first.gmail_id.as_deref(), Some("1781234567890123456"));
        assert_eq!(first.thread.as_deref(), Some("1781234567890123000"));
        assert_eq!(first.received, Some(1_767_225_600));
        assert_eq!(
            first.labels,
            [
                "Inbox",
                "Unread",
                "Trips, 2026",
                "Category Promotions",
                "Café"
            ]
        );
        assert_eq!(first.details.as_ref().unwrap().subject, "Hello");
        assert!(contents.ends_with(b"Hi there.\r\nFrom the start.\r\n>>From kept as is.\r\n"));
        let (second, contents) = &all[1];
        assert_eq!(second.received, Some(1_767_225_600 + 86_400 + 12 * 3600));
        assert!(contents.ends_with(b"From what I see, this line isn't a new message.\r\n"));
        assert_eq!(second.offset, mbox.len() as u64);
        assert!(first.offset < second.offset);
    }

    #[test]
    fn reads_dates_and_leaves_out_what_isnt_a_from_line() {
        assert_eq!(date_of("Thu Jan 01 00:00:00 +0000 1970"), Some(0));
        assert_eq!(date_of("Mon Feb 29 12:00:00 2028"), Some(1_835_438_400));
        assert_eq!(date_of("Thu Jan 01 25:00:00 +0000 1970"), None);
        assert_eq!(from_line(b"From someone"), None);
        assert_eq!(from_line(b"From x@y.com yesterday"), None);
        assert_eq!(
            from_line(b"From x@y.com Thu Jan 01 00:00:00 1970"),
            Some(FromLine {
                id: None,
                date: Some(0)
            })
        );
    }

    #[test]
    fn says_when_a_message_is_too_large() {
        let mut mbox = b"From 1@xxx Thu Jan 01 00:00:00 +0000 2026\n\n".to_vec();
        let line = vec![b'a'; 1023];
        for _ in 0..(MAX_MESSAGE / 1024 + 2) {
            mbox.extend_from_slice(&line);
            mbox.push(b'\n');
        }
        mbox.extend_from_slice(
            b"\nFrom 2@xxx Thu Jan 01 00:00:00 +0000 2026\nSubject: Small\n\nHi\n",
        );
        let all = messages(&mbox);
        assert_eq!(all.len(), 2);
        assert!(all[0].0.too_large && all[0].1.is_empty());
        assert_eq!(all[0].0.gmail_id.as_deref(), Some("1"));
        assert!(!all[1].0.too_large);
        assert_eq!(all[1].1, b"Subject: Small\n\nHi\n");
    }
}
