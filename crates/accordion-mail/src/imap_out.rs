//! What `mail-imap` writes back to mail apps ([`crate::imap_in`]): IMAP's
//! strings, a message's envelope and structure, the parts of it an app
//! asks for, and folder names. It runs in the sandbox, on messages from
//! anyone.

use mail_parser::{MessageParser, MessagePart, PartKind};

use crate::imap_frames::{ANSWERED, DELETED, DRAFT, FLAGGED, FORWARDED, SEEN};

/// Writes `bytes` as an IMAP string: quoted where it can be, else as a
/// literal.
pub(crate) fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    let quotable = bytes.len() <= 1024 && bytes.iter().all(|&b| (0x20..0x7f).contains(&b));
    if quotable {
        out.push(b'"');
        for &b in bytes {
            if b == b'"' || b == b'\\' {
                out.push(b'\\');
            }
            out.push(b);
        }
        out.push(b'"');
    } else {
        literal(out, bytes);
    }
}

/// Writes `bytes` as a literal, which can hold anything.
pub(crate) fn literal(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
    out.extend_from_slice(bytes);
}

pub(crate) fn nstring(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    match bytes {
        Some(bytes) => string(out, bytes),
        None => out.extend_from_slice(b"NIL"),
    }
}

/// A message's flags, as a parenthesized list.
pub(crate) fn flags(out: &mut Vec<u8>, bits: u8) {
    let names = [
        (SEEN, "\\Seen"),
        (FLAGGED, "\\Flagged"),
        (ANSWERED, "\\Answered"),
        (DRAFT, "\\Draft"),
        (FORWARDED, "$Forwarded"),
        (DELETED, "\\Deleted"),
    ];
    out.push(b'(');
    let mut first = true;
    for (bit, name) in names {
        if bits & bit != 0 {
            if !first {
                out.push(b' ');
            }
            out.extend_from_slice(name.as_bytes());
            first = false;
        }
    }
    out.push(b')');
}

/// The time a message arrived, from the database's
/// `2026-12-25T08:00:00.000Z` to IMAP's `25-Dec-2026 08:00:00 +0000`.
pub(crate) fn internal_date(at: &str) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let bytes = at.as_bytes();
    let shaped = bytes.len() >= 19
        && bytes[..19]
            .iter()
            .enumerate()
            .all(|(index, b)| match index {
                4 | 7 => *b == b'-',
                10 => *b == b'T' || *b == b' ',
                13 | 16 => *b == b':',
                _ => b.is_ascii_digit(),
            });
    let month = at
        .get(5..7)
        .and_then(|month| month.parse::<usize>().ok())
        .and_then(|month| MONTHS.get(month.checked_sub(1)?));
    match (shaped, month) {
        (true, Some(month)) => format!("{}-{month}-{} {} +0000", &at[8..10], &at[..4], &at[11..19]),
        // The database always writes the shape above, so this is never
        // seen, but an app must get a date it can read.
        _ => "01-Jan-1970 00:00:00 +0000".to_owned(),
    }
}

/// The header's fields, unfolded: each name and its value as written.
pub(crate) fn header_fields(header: &[u8]) -> Vec<(&[u8], Vec<u8>)> {
    let mut fields: Vec<(&[u8], Vec<u8>)> = Vec::new();
    for line in header.split_inclusive(|&b| b == b'\n') {
        let trimmed = trim_end(line);
        if trimmed.is_empty() {
            break;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if let Some((_, value)) = fields.last_mut() {
                value.extend_from_slice(trimmed);
            }
            continue;
        }
        let Some(colon) = trimmed.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = trim_end(&trimmed[..colon]);
        let value = trim_start(&trimmed[colon + 1..]);
        fields.push((name, value.to_vec()));
    }
    fields
}

fn trim_end(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |at| at + 1);
    &bytes[..end]
}

fn trim_start(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    &bytes[start..]
}

/// The first field named `name` in a header.
pub(crate) fn field<'a>(fields: &'a [(&[u8], Vec<u8>)], name: &str) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|(found, _)| found.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, value)| value.as_slice())
}

/// The lines of a header whose names are in `names`, or with `not`, the
/// rest, ending with the blank line, as `HEADER.FIELDS` asks.
pub(crate) fn header_lines(header: &[u8], names: &[Vec<u8>], not: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut keeping = false;
    for line in header.split_inclusive(|&b| b == b'\n') {
        if trim_end(line).is_empty() {
            break;
        }
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            let name = line
                .iter()
                .position(|&b| b == b':')
                .map(|colon| trim_end(&line[..colon]));
            let named = name
                .is_some_and(|name| names.iter().any(|wanted| wanted.eq_ignore_ascii_case(name)));
            keeping = named != not && name.is_some();
        }
        if keeping {
            out.extend_from_slice(line);
            if !line.ends_with(b"\n") {
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// A message's envelope, from its header's fields as written.
pub(crate) fn envelope(out: &mut Vec<u8>, header: &[u8]) {
    let fields = header_fields(header);
    let get = |name| field(&fields, name);
    out.push(b'(');
    nstring(out, get("Date"));
    out.push(b' ');
    nstring(out, get("Subject"));
    let from = get("From");
    for (name, fallback) in [
        ("From", None),
        ("Sender", from),
        ("Reply-To", from),
        ("To", None),
        ("Cc", None),
        ("Bcc", None),
    ] {
        out.push(b' ');
        addresses(
            out,
            get(name).filter(|value| !value.is_empty()).or(fallback),
        );
    }
    out.push(b' ');
    nstring(out, get("In-Reply-To"));
    out.push(b' ');
    nstring(out, get("Message-ID"));
    out.push(b')');
}

/// One of an address list's entries, as an envelope has them.
#[derive(Debug, PartialEq, Eq)]
enum Entry {
    Mailbox {
        name: Option<Vec<u8>>,
        mailbox: Vec<u8>,
        host: Vec<u8>,
    },
    GroupStart(Vec<u8>),
    GroupEnd,
}

fn addresses(out: &mut Vec<u8>, value: Option<&[u8]>) {
    let entries = value.map(parse_addresses).unwrap_or_default();
    if entries.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for entry in entries {
        out.push(b'(');
        match entry {
            Entry::Mailbox {
                name,
                mailbox,
                host,
            } => {
                nstring(out, name.as_deref());
                out.extend_from_slice(b" NIL ");
                string(out, &mailbox);
                out.push(b' ');
                string(out, &host);
            }
            Entry::GroupStart(name) => {
                out.extend_from_slice(b"NIL NIL ");
                string(out, &name);
                out.extend_from_slice(b" NIL");
            }
            Entry::GroupEnd => out.extend_from_slice(b"NIL NIL NIL NIL"),
        }
        out.push(b')');
    }
    out.push(b')');
}

/// The pieces of an address list, with comments left out.
#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(Vec<u8>),
    Quoted(Vec<u8>),
    Angle(Vec<u8>),
    Comma,
    Colon,
    Semicolon,
}

fn tokens(value: &[u8]) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < value.len() {
        match value[at] {
            b' ' | b'\t' | b'\r' | b'\n' => at += 1,
            b',' => {
                tokens.push(Token::Comma);
                at += 1;
            }
            b':' => {
                tokens.push(Token::Colon);
                at += 1;
            }
            b';' => {
                tokens.push(Token::Semicolon);
                at += 1;
            }
            b'(' => {
                let mut depth = 0;
                while at < value.len() {
                    match value[at] {
                        b'\\' => at += 1,
                        b'(' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                at += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    at += 1;
                }
            }
            b'"' => {
                let mut text = Vec::new();
                at += 1;
                while at < value.len() && value[at] != b'"' {
                    if value[at] == b'\\' && at + 1 < value.len() {
                        at += 1;
                    }
                    text.push(value[at]);
                    at += 1;
                }
                at += 1;
                tokens.push(Token::Quoted(text));
            }
            b'<' => {
                let end = value[at..]
                    .iter()
                    .position(|&b| b == b'>')
                    .map_or(value.len(), |end| at + end);
                let inside: Vec<u8> = value[at + 1..end]
                    .iter()
                    .copied()
                    .filter(|b| !b.is_ascii_whitespace())
                    .collect();
                tokens.push(Token::Angle(inside));
                at = end + 1;
            }
            _ => {
                let start = at;
                while at < value.len() && !b" \t\r\n,:;(\"<".contains(&value[at]) {
                    at += 1;
                }
                tokens.push(Token::Word(value[start..at].to_vec()));
            }
        }
    }
    tokens
}

fn parse_addresses(value: &[u8]) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut phrase: Vec<Vec<u8>> = Vec::new();
    let mut angle: Option<Vec<u8>> = None;
    let mut in_group = false;
    let finish =
        |phrase: &mut Vec<Vec<u8>>, angle: &mut Option<Vec<u8>>, entries: &mut Vec<Entry>| {
            let (name, spec) = match angle.take() {
                Some(spec) => (phrase.join(&b' ')[..].to_vec(), spec),
                None => (Vec::new(), phrase.concat()),
            };
            phrase.clear();
            // A route before the address, as in <@relay:sam@example.com>,
            // isn't part of it.
            let spec = match spec.iter().rposition(|&b| b == b':') {
                Some(colon) if spec.first() == Some(&b'@') => spec[colon + 1..].to_vec(),
                _ => spec,
            };
            if spec.is_empty() {
                return;
            }
            let (mailbox, host) = match spec.iter().rposition(|&b| b == b'@') {
                Some(at) => (spec[..at].to_vec(), spec[at + 1..].to_vec()),
                None => (spec, b"MISSING_DOMAIN".to_vec()),
            };
            entries.push(Entry::Mailbox {
                name: (!name.is_empty()).then_some(name),
                mailbox,
                host,
            });
        };
    for token in tokens(value) {
        match token {
            Token::Word(word) | Token::Quoted(word) => phrase.push(word),
            Token::Angle(spec) => angle = Some(spec),
            Token::Comma => finish(&mut phrase, &mut angle, &mut entries),
            Token::Colon if angle.is_none() && !in_group => {
                entries.push(Entry::GroupStart(phrase.join(&b' ')));
                phrase.clear();
                in_group = true;
            }
            Token::Colon => phrase.push(b":".to_vec()),
            Token::Semicolon => {
                finish(&mut phrase, &mut angle, &mut entries);
                if in_group {
                    entries.push(Entry::GroupEnd);
                    in_group = false;
                }
            }
        }
    }
    finish(&mut phrase, &mut angle, &mut entries);
    if in_group {
        entries.push(Entry::GroupEnd);
    }
    entries
}

/// A message's structure, as BODYSTRUCTURE, or with `extended` false, as
/// BODY has it.
pub(crate) fn body_structure(out: &mut Vec<u8>, root: &MessagePart<'_>, extended: bool) {
    part_structure(out, root, extended, 0);
}

/// How deep nested messages and parts are followed.
const MAX_DEPTH: u32 = 50;

fn part_structure(out: &mut Vec<u8>, part: &MessagePart<'_>, extended: bool, depth: u32) {
    let content_type = part.content_type();
    let kind = content_type
        .as_ref()
        .map(|ct| ct.ctype().to_ascii_lowercase())
        .unwrap_or_else(|| "text".into());
    let subtype = content_type
        .as_ref()
        .and_then(|ct| ct.subtype())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| {
            if kind == "text" {
                "plain".into()
            } else {
                "octet-stream".into()
            }
        });
    let parameters = |out: &mut Vec<u8>| {
        let attributes: Vec<(&str, &str)> = content_type
            .as_ref()
            .map(|ct| ct.attributes().collect())
            .unwrap_or_default();
        if attributes.is_empty() {
            if kind == "text" && content_type.is_none() {
                out.extend_from_slice(b"(\"charset\" \"us-ascii\")");
            } else {
                out.extend_from_slice(b"NIL");
            }
            return;
        }
        out.push(b'(');
        for (index, (name, value)) in attributes.iter().enumerate() {
            if index > 0 {
                out.push(b' ');
            }
            string(out, name.to_ascii_lowercase().as_bytes());
            out.push(b' ');
            string(out, value.as_bytes());
        }
        out.push(b')');
    };

    if matches!(part.kind(), PartKind::Multipart) && depth < MAX_DEPTH {
        out.push(b'(');
        let mut any = false;
        for child in part.children() {
            part_structure(out, &child, extended, depth + 1);
            any = true;
        }
        if !any {
            // IMAP has no empty multipart, so an empty one shows as one
            // empty text part.
            out.extend_from_slice(b"(\"text\" \"plain\" NIL NIL NIL \"7bit\" 0 0)");
        }
        out.push(b' ');
        string(out, subtype.as_bytes());
        if extended {
            out.push(b' ');
            parameters(out);
            disposition_and_rest(out, part);
        }
        out.push(b')');
        return;
    }

    let body = part.raw_body();
    out.push(b'(');
    string(out, kind.as_bytes());
    out.push(b' ');
    string(out, subtype.as_bytes());
    out.push(b' ');
    parameters(out);
    out.push(b' ');
    nstring(out, part.content_id().map(str::as_bytes));
    out.push(b' ');
    nstring(out, part.content_description().map(str::as_bytes));
    out.push(b' ');
    let encoding = part
        .content_transfer_encoding()
        .map(|encoding| encoding.trim().to_ascii_lowercase())
        .filter(|encoding| !encoding.is_empty())
        .unwrap_or_else(|| "7bit".into());
    string(out, encoding.as_bytes());
    out.extend_from_slice(format!(" {}", body.len()).as_bytes());
    match part.nested() {
        Some(nested) if kind == "message" && depth < MAX_DEPTH => {
            out.push(b' ');
            envelope(out, nested.root_part().raw_headers());
            out.push(b' ');
            part_structure(out, &nested.root_part(), extended, depth + 1);
            out.extend_from_slice(format!(" {}", lines(body)).as_bytes());
        }
        Some(_) | None if kind == "message" && subtype == "rfc822" => {
            // A message/rfc822 part must have an envelope and structure,
            // so one that couldn't be read gets empty ones.
            out.extend_from_slice(
                b" (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) (\"text\" \"plain\" NIL NIL NIL \"7bit\" 0 0)",
            );
            out.extend_from_slice(format!(" {}", lines(body)).as_bytes());
        }
        _ if kind == "text" => out.extend_from_slice(format!(" {}", lines(body)).as_bytes()),
        _ => {}
    }
    if extended {
        out.extend_from_slice(b" NIL");
        disposition_and_rest(out, part);
    }
    out.push(b')');
}

/// The extension data both kinds of part end with: disposition, language,
/// and location.
fn disposition_and_rest(out: &mut Vec<u8>, part: &MessagePart<'_>) {
    out.push(b' ');
    match part.content_disposition() {
        Some(disposition) => {
            out.push(b'(');
            string(out, disposition.ctype().to_ascii_lowercase().as_bytes());
            let attributes: Vec<(&str, &str)> = disposition.attributes().collect();
            if attributes.is_empty() {
                out.extend_from_slice(b" NIL");
            } else {
                out.extend_from_slice(b" (");
                for (index, (name, value)) in attributes.iter().enumerate() {
                    if index > 0 {
                        out.push(b' ');
                    }
                    string(out, name.to_ascii_lowercase().as_bytes());
                    out.push(b' ');
                    string(out, value.as_bytes());
                }
                out.push(b')');
            }
            out.push(b')');
        }
        None => out.extend_from_slice(b"NIL"),
    }
    out.push(b' ');
    let languages: Vec<String> = part
        .content_language()
        .map(|list| list.iter().map(str::to_owned).collect())
        .unwrap_or_default();
    match languages.as_slice() {
        [] => out.extend_from_slice(b"NIL"),
        [one] => string(out, one.as_bytes()),
        many => {
            out.push(b'(');
            for (index, language) in many.iter().enumerate() {
                if index > 0 {
                    out.push(b' ');
                }
                string(out, language.as_bytes());
            }
            out.push(b')');
        }
    }
    out.push(b' ');
    nstring(out, part.content_location().map(str::as_bytes));
}

/// How many lines `body` has, as BODYSTRUCTURE counts them.
fn lines(body: &[u8]) -> usize {
    let breaks = body.iter().filter(|&&b| b == b'\n').count();
    match body.last() {
        Some(b'\n') | None => breaks,
        Some(_) => breaks + 1,
    }
}

/// What part of a message an app asks for, from `BODY[...]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Wanted {
    /// The whole message, or with a part number, that part's body.
    Whole,
    Header,
    Fields {
        names: Vec<Vec<u8>>,
        not: bool,
    },
    Text,
    Mime,
}

/// The bytes of `wanted` in `part`, a list of part numbers from the top,
/// or `None` when the message has no such part.
pub(crate) fn section(contents: &[u8], part: &[u32], wanted: &Wanted) -> Option<Vec<u8>> {
    if part.is_empty() {
        return message_section(contents, wanted);
    }
    let parsed = MessageParser::default().parse(contents)?;
    let found = find_part(parsed.root_part(), part)?;
    match wanted {
        Wanted::Mime => Some(found.raw_headers().to_vec()),
        Wanted::Whole => Some(found.raw_body().to_vec()),
        // Only a nested message has a header and text of its own.
        Wanted::Header | Wanted::Fields { .. } | Wanted::Text => {
            found.nested()?;
            message_section(found.raw_body(), wanted)
        }
    }
}

fn message_section(contents: &[u8], wanted: &Wanted) -> Option<Vec<u8>> {
    let end = header_end(contents);
    Some(match wanted {
        Wanted::Whole => contents.to_vec(),
        Wanted::Header => contents[..end].to_vec(),
        Wanted::Fields { names, not } => header_lines(&contents[..end], names, *not),
        Wanted::Text => contents[end..].to_vec(),
        Wanted::Mime => return None,
    })
}

/// Where a message's header ends, with the blank line after it.
pub(crate) fn header_end(bytes: &[u8]) -> usize {
    let mut at = 0;
    while at < bytes.len() {
        let end = bytes[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |end| at + end + 1);
        if trim_end(&bytes[at..end]).is_empty() {
            return end;
        }
        at = end;
    }
    bytes.len()
}

/// Follows IMAP's part numbers: a multipart's parts count from 1, and a
/// message that isn't multipart has only part 1, its body. A nested
/// message's parts are numbered as the message's own.
fn find_part<'m>(root: MessagePart<'m>, path: &[u32]) -> Option<MessagePart<'m>> {
    let (&first, rest) = path.split_first()?;
    let mut part = match root.kind() {
        PartKind::Multipart => root
            .children()
            .nth(usize::try_from(first).ok()?.checked_sub(1)?)?,
        _ if first == 1 => root,
        _ => return None,
    };
    for &number in rest {
        let index = usize::try_from(number).ok()?.checked_sub(1)?;
        part = match part.kind() {
            PartKind::Multipart => part.children().nth(index)?,
            PartKind::Message(_) => {
                let nested = part.nested()?;
                let root = nested.root_part();
                match root.kind() {
                    PartKind::Multipart => root.children().nth(index)?,
                    _ if index == 0 => root,
                    _ => return None,
                }
            }
            _ => return None,
        };
    }
    Some(part)
}

/// A folder name in IMAP's modified UTF-7, as mail apps expect without
/// UTF-8 turned on.
pub(crate) fn encode_utf7(name: &str) -> String {
    let mut out = String::new();
    let mut pending: Vec<u16> = Vec::new();
    let flush = |out: &mut String, pending: &mut Vec<u16>| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|unit| unit.to_be_bytes()).collect();
        let mut encoded = base64ct::Base64Unpadded::encode_string(&bytes);
        encoded = encoded.replace('/', ",");
        out.push('&');
        out.push_str(&encoded);
        out.push('-');
        pending.clear();
    };
    for c in name.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut out, &mut pending);
            match c {
                '&' => out.push_str("&-"),
                c => out.push(c),
            }
        } else {
            let mut units = [0; 2];
            pending.extend_from_slice(c.encode_utf16(&mut units));
        }
    }
    flush(&mut out, &mut pending);
    out
}

use base64ct::Encoding as _;

/// Whether `name` matches a LIST pattern, where `*` is anything and `%` is
/// anything but the delimiter.
pub(crate) fn matches_pattern(pattern: &[u8], name: &[u8]) -> bool {
    // Patterns are short, and each `*` or `%` tries every split, so the
    // work is kept down by memoizing where each pair has been.
    let mut seen = std::collections::HashSet::new();
    fn go(
        pattern: &[u8],
        name: &[u8],
        p: usize,
        n: usize,
        seen: &mut std::collections::HashSet<(usize, usize)>,
    ) -> bool {
        if !seen.insert((p, n)) {
            return false;
        }
        match pattern.get(p) {
            None => n == name.len(),
            Some(b'*') => (n..=name.len()).any(|next| go(pattern, name, p + 1, next, seen)),
            Some(b'%') => {
                let stop = name[n..]
                    .iter()
                    .position(|&b| b == b'/')
                    .map_or(name.len(), |at| n + at);
                (n..=stop).any(|next| go(pattern, name, p + 1, next, seen))
            }
            Some(&c) => name.get(n) == Some(&c) && go(pattern, name, p + 1, n + 1, seen),
        }
    }
    go(pattern, name, 0, 0, &mut seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(out: Vec<u8>) -> String {
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn writes_strings_that_survive_the_trip() {
        let mut out = Vec::new();
        string(&mut out, b"Say \"hi\" \\ bye");
        assert_eq!(text(out), r#""Say \"hi\" \\ bye""#);
        let mut out = Vec::new();
        string(&mut out, "Zoë".as_bytes());
        assert_eq!(out, b"{4}\r\nZo\xc3\xab");
        let mut out = Vec::new();
        string(&mut out, b"two\r\nlines");
        assert_eq!(out, b"{10}\r\ntwo\r\nlines");
    }

    #[test]
    fn writes_dates_as_imap_does() {
        assert_eq!(
            internal_date("2026-12-05T08:03:09.120Z"),
            "05-Dec-2026 08:03:09 +0000"
        );
        assert_eq!(internal_date("nonsense"), "01-Jan-1970 00:00:00 +0000");
        assert_eq!(
            internal_date("2026-13-05 08:03:09"),
            "01-Jan-1970 00:00:00 +0000"
        );
    }

    #[test]
    fn reads_address_lists_as_written() {
        let entries = parse_addresses(
            b"\"Rivera, Sam\" <sam@example.com>, lee@example.org (Lee), =?UTF-8?Q?Zo=C3=AB?= <zoe@x.test>",
        );
        assert_eq!(
            entries,
            vec![
                Entry::Mailbox {
                    name: Some(b"Rivera, Sam".to_vec()),
                    mailbox: b"sam".to_vec(),
                    host: b"example.com".to_vec()
                },
                Entry::Mailbox {
                    name: None,
                    mailbox: b"lee".to_vec(),
                    host: b"example.org".to_vec()
                },
                Entry::Mailbox {
                    name: Some(b"=?UTF-8?Q?Zo=C3=AB?=".to_vec()),
                    mailbox: b"zoe".to_vec(),
                    host: b"x.test".to_vec()
                },
            ]
        );
        assert_eq!(
            parse_addresses(b"Family: sam@example.com, kim@example.com;, undisclosed-recipients:;"),
            vec![
                Entry::GroupStart(b"Family".to_vec()),
                Entry::Mailbox {
                    name: None,
                    mailbox: b"sam".to_vec(),
                    host: b"example.com".to_vec()
                },
                Entry::Mailbox {
                    name: None,
                    mailbox: b"kim".to_vec(),
                    host: b"example.com".to_vec()
                },
                Entry::GroupEnd,
                Entry::GroupStart(b"undisclosed-recipients".to_vec()),
                Entry::GroupEnd,
            ]
        );
    }

    #[test]
    fn writes_an_envelope_from_the_header() {
        let mut out = Vec::new();
        envelope(
            &mut out,
            b"From: Sam <sam@example.com>\r\nTo: lee@example.org\r\nSubject: Lunch\r\n  today\r\nMessage-ID: <1@x>\r\n\r\n",
        );
        assert_eq!(
            text(out),
            "(NIL \"Lunch  today\" ((\"Sam\" NIL \"sam\" \"example.com\")) ((\"Sam\" NIL \"sam\" \"example.com\")) \
             ((\"Sam\" NIL \"sam\" \"example.com\")) ((NIL NIL \"lee\" \"example.org\")) NIL NIL NIL \"<1@x>\")"
        );
    }

    #[test]
    fn describes_a_message_with_an_attachment() {
        let message = b"From: sam@example.com\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello.\r\nBye.\r\n\
--b\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--b--\r\n";
        let parsed = MessageParser::default().parse(&message[..]).unwrap();
        let mut out = Vec::new();
        body_structure(&mut out, &parsed.root_part(), true);
        assert_eq!(
            text(out),
            "((\"text\" \"plain\" (\"charset\" \"utf-8\") NIL NIL \"7bit\" 12 2 NIL NIL NIL NIL)\
             (\"application\" \"pdf\" (\"name\" \"a.pdf\") NIL NIL \"base64\" 8 NIL (\"attachment\" (\"filename\" \"a.pdf\")) NIL NIL) \
             \"mixed\" (\"boundary\" \"b\") NIL NIL NIL)"
        );
        assert_eq!(
            section(message, &[1], &Wanted::Whole).unwrap(),
            b"Hello.\r\nBye."
        );
        assert_eq!(
            section(message, &[2], &Wanted::Mime).unwrap(),
            b"Content-Type: application/pdf; name=\"a.pdf\"\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n"
        );
        assert_eq!(section(message, &[3], &Wanted::Whole), None);
        assert_eq!(section(message, &[1], &Wanted::Header), None);
        assert_eq!(
            section(
                message,
                &[],
                &Wanted::Fields {
                    names: vec![b"from".to_vec()],
                    not: false
                }
            )
            .unwrap(),
            b"From: sam@example.com\r\n\r\n"
        );
    }

    #[test]
    fn writes_folder_names_as_mail_apps_expect() {
        assert_eq!(encode_utf7("Work/Invoices"), "Work/Invoices");
        assert_eq!(encode_utf7("Tom & Jerry"), "Tom &- Jerry");
        assert_eq!(encode_utf7("Résumé"), "R&AOk-sum&AOk-");
        assert_eq!(encode_utf7("日本語"), "&ZeVnLIqe-");
        for name in ["Résumé", "日本語/Tom & Jerry", "🎉 Party"] {
            assert_eq!(crate::imap::decode_utf7(&encode_utf7(name)), name);
        }
    }

    #[test]
    fn matches_list_patterns() {
        assert!(matches_pattern(b"*", b"Work/Invoices"));
        assert!(!matches_pattern(b"%", b"Work/Invoices"));
        assert!(matches_pattern(b"Work/%", b"Work/Invoices"));
        assert!(matches_pattern(b"W*s", b"Work/Invoices"));
        assert!(!matches_pattern(b"Work", b"Work/Invoices"));
        assert!(matches_pattern(b"", b""));
    }
}
