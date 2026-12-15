//! Showing a message: its text as a page that can't run or fetch anything.
//!
//! The sandbox answers [`COMMAND`] with the page's contents, written again
//! from what the message holds (decision 44). Only tags and attributes on
//! the lists below are ever written, with text escaped, and styles lose
//! anything that names an address. The server sends it with a policy that
//! allows no scripts and no other server, and the browser shows it in a
//! frame with scripts off, so a mistake here alone lets nothing out.
//!
//! A message that sets no colors of its own takes the reader's, so it
//! follows light and dark. One that does is shown on white, as its sender
//! saw it.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use ego_tree::NodeId;
use ego_tree::iter::Edge;
use mail_parser::{Message, MessageParser, MessagePart, PartKind};
use scraper::{Html, Node, node::Element};
use serde::{Deserialize, Serialize};

/// The command the server's program answers, with the message on standard
/// input.
pub const COMMAND: &str = "mail-show";

/// Goes up when messages are written differently, so browsers fetch them
/// again.
pub(crate) const VERSION: u32 = 2;

/// The argument to [`COMMAND`] that shows pictures from the internet,
/// through the server.
pub const WITH_PICTURES: &str = "pictures";

/// The argument to [`QUOTE_COMMAND`], after the name, for a forward, which
/// keeps pictures from the internet where they are.
pub const FORWARD: &str = "forward";

/// The most pictures from the internet one message shows.
const MAX_REMOTE: usize = 500;

/// The most HTML one message shows.
const MAX_PAGE: usize = 16 * 1024 * 1024;

/// Tags deeper than this are left out, with their text kept, since browsers
/// stop nesting around here too.
const MAX_DEPTH: usize = 400;

/// A message's contents for a page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shown {
    pub html: String,
    /// Whether the sender chose colors.
    pub styled: bool,
    /// How many pictures would have come from the internet, and haven't.
    pub blocked: u32,
    /// The web addresses of the message's pictures from the internet, in
    /// order. When they're shown, the page asks the server for each by its
    /// place here, so the server only ever fetches addresses the message
    /// has.
    #[serde(default)]
    pub remote: Vec<String>,
}

/// Writes a message's contents for a page, with pictures from the internet
/// shown through the server or left out. `None` if it's too broken to read,
/// or too long to show.
pub fn show(contents: &[u8], with_pictures: bool) -> Option<Shown> {
    let message = MessageParser::default().parse(contents)?;
    let mut pictures = Pictures {
        by_id: pictures_by_id(&message),
        remote: if with_pictures {
            Remote::Server
        } else {
            Remote::LeftOut
        },
        ..Pictures::default()
    };
    write_body(&message, &mut pictures)
}

fn write_body(message: &Message<'_>, pictures: &mut Pictures) -> Option<Shown> {
    let mut shown = Shown::default();
    for part in message.html_body() {
        match part.kind() {
            PartKind::Html => write_html(&mut shown, &part.text()?, pictures),
            PartKind::Text => write_text(&mut shown, &part, pictures.quoted.is_none()),
            _ if is_picture(&part) => {
                let _ = write!(
                    shown.html,
                    "<p><img src=\"{}\" alt=\"{}\"></p>",
                    pictures.address(part.id()),
                    escaped(part.attachment_name().unwrap_or_default())
                );
            }
            _ => {}
        }
        if shown.html.len() > MAX_PAGE {
            return None;
        }
    }
    match pictures.remote {
        Remote::LeftOut => shown.blocked = pictures.found.len() as u32,
        Remote::Server => shown.remote = pictures.found.clone(),
        Remote::Kept => {}
    }
    Some(shown)
}

/// The command that writes a message for quoting in an answer. Its
/// argument is a name for the quote that no other in the message has: 32
/// letters and digits.
pub const QUOTE_COMMAND: &str = "mail-quote";

/// A message, as an answer to it or a forward of it carries it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quoted {
    pub html: String,
    pub text: String,
    /// The pictures it shows: their parts of the message, and the IDs it
    /// shows them by.
    pub pictures: Vec<(u32, String)>,
}

/// Writes a message for quoting as `name`. It's as safe as one that's
/// shown, though whoever gets it has their own copy written again. A
/// forward keeps pictures from the internet, as the sender wrote them; an
/// answer leaves them out.
pub fn quote(contents: &[u8], name: &str, forward: bool) -> Option<Quoted> {
    let message = MessageParser::default().parse(contents)?;
    let mut pictures = Pictures {
        by_id: pictures_by_id(&message),
        quoted: Some(name.to_owned()),
        remote: if forward {
            Remote::Kept
        } else {
            Remote::LeftOut
        },
        ..Pictures::default()
    };
    let shown = write_body(&message, &mut pictures)?;
    let text: Vec<String> = message
        .text_bodies()
        .map(|text| text.into_owned())
        .collect();
    Some(Quoted {
        html: format!("<div class=\"q{name}\">{}</div>", shown.html),
        text: text.join("\n"),
        pictures: pictures
            .used
            .iter()
            .map(|part| (*part, quoted_id(*part, name)))
            .collect(),
    })
}

fn quoted_id(part: u32, name: &str) -> String {
    format!("p{part}.{name}@accordion")
}

/// The message's own pictures, and how its text shows them.
#[derive(Default)]
struct Pictures {
    /// Their parts, by the IDs the text has.
    by_id: HashMap<String, u32>,
    /// For a quote, its name. Its pictures go with it, under new IDs.
    quoted: Option<String>,
    /// Which ones the quote shows.
    used: BTreeSet<u32>,
    /// What happens to pictures from the internet.
    remote: Remote,
    /// Their addresses, in order.
    found: Vec<String>,
}

/// What happens to a message's pictures from the internet.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Remote {
    #[default]
    LeftOut,
    /// Shown from the server, which fetches them.
    Server,
    /// Left where they are, for a forward.
    Kept,
}

impl Pictures {
    /// Where the page asks for the picture at `address`, if it's one from
    /// the internet that's shown.
    fn remote(&mut self, address: &str) -> Option<String> {
        let web = web_address(address)?;
        let place = match self.found.iter().position(|known| *known == web) {
            Some(place) => place,
            None if self.found.len() < MAX_REMOTE => {
                self.found.push(web.clone());
                self.found.len() - 1
            }
            None => return None,
        };
        match self.remote {
            Remote::LeftOut => None,
            Remote::Kept => Some(web),
            Remote::Server => Some(format!("pictures/{place}")),
        }
    }
}

/// `address` as a whole web address, if it's one: `http` or `https`, or
/// starting with `//`, which a browser fetches with `https`.
fn web_address(address: &str) -> Option<String> {
    let address = address.trim();
    if address.len() > 4096 || address.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    let lower = address.to_ascii_lowercase();
    let address = if lower.starts_with("//") {
        format!("https:{address}")
    } else if lower.starts_with("https://") || lower.starts_with("http://") {
        address.to_owned()
    } else {
        return None;
    };
    // There's a name after the slashes.
    let rest = &address[address.find("//")? + 2..];
    (!rest.is_empty() && !rest.starts_with('/')).then_some(address)
}

impl Pictures {
    fn address(&mut self, part: u32) -> String {
        match &self.quoted {
            None => format!("parts/{part}?show=1"),
            Some(name) => {
                self.used.insert(part);
                format!("cid:{}", quoted_id(part, name))
            }
        }
    }
}

/// The kinds of picture every browser shows, which can't hold anything
/// that runs.
pub(crate) fn picture_type(content_type: &str) -> Option<&'static str> {
    ["image/png", "image/jpeg", "image/gif", "image/webp"]
        .into_iter()
        .find(|known| {
            known.eq_ignore_ascii_case(content_type)
                // What some programs call it.
                || (*known == "image/jpeg" && content_type.eq_ignore_ascii_case("image/jpg"))
        })
}

fn is_picture(part: &MessagePart<'_>) -> bool {
    part.content_type().is_some_and(|kind| {
        picture_type(&format!(
            "{}/{}",
            kind.ctype(),
            kind.subtype().unwrap_or("")
        ))
        .is_some()
    })
}

/// The message's own pictures, by the ID its text shows them by.
fn pictures_by_id(message: &Message<'_>) -> HashMap<String, u32> {
    message
        .parts()
        .filter(is_picture)
        .filter_map(|part| Some((part.content_id()?.to_owned(), part.id())))
        .collect()
}

/// The ID in a `cid:` address.
fn content_id(address: &str) -> Option<String> {
    let id = address
        .trim()
        .get(..4)
        .filter(|start| start.eq_ignore_ascii_case("cid:"))
        .map(|_| &address.trim()[4..])?;
    Some(decoded(id).trim_matches(['<', '>']).to_owned())
}

/// `text` with its percent escapes read.
fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = (bytes[at] == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match hex {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The IDs of the pictures the message's HTML shows in its text, for
/// telling them from its attachments. It looks for them without reading the
/// HTML, so it's quick for every message that arrives.
pub(crate) fn shown_ids(message: &Message<'_>) -> Vec<String> {
    let mut ids = Vec::new();
    for part in message.html_body() {
        if !matches!(part.kind(), PartKind::Html) {
            continue;
        }
        let Some(text) = part.text() else { continue };
        for (at, _) in text.match_indices("cid:") {
            let id = &text[at..];
            let end = id
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '>' | ')'))
                .unwrap_or(id.len());
            ids.extend(content_id(&id[..end].replace("&amp;", "&")));
        }
    }
    ids
}

// HTML.

/// Tags written as they are. Any other tag is left out, with what's inside
/// it kept.
const TAGS: &[&str] = &[
    "a",
    "abbr",
    "address",
    "article",
    "aside",
    "b",
    "bdi",
    "bdo",
    "big",
    "blockquote",
    "br",
    "caption",
    "center",
    "cite",
    "code",
    "col",
    "colgroup",
    "dd",
    "del",
    "dfn",
    "div",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "font",
    "footer",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "i",
    "img",
    "ins",
    "kbd",
    "li",
    "main",
    "mark",
    "nav",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "samp",
    "section",
    "small",
    "span",
    "strike",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "time",
    "tr",
    "tt",
    "u",
    "ul",
    "var",
    "wbr",
];

/// Tags left out with everything inside them.
const DROPPED: &[&str] = &[
    "script",
    "head",
    "title",
    "template",
    "noscript",
    "iframe",
    "object",
    "embed",
    "applet",
    "svg",
    "math",
    "textarea",
    "select",
    "input",
    "button",
    "audio",
    "video",
    "canvas",
    "xmp",
    "noembed",
    "noframes",
    "plaintext",
    "frameset",
];

/// Tags without a closing one.
const EMPTY: &[&str] = &["br", "col", "hr", "img", "wbr"];

/// Attributes written as they are, on any tag. They say how things look,
/// and none can hold an address or anything that runs.
const ATTRIBUTES: &[&str] = &[
    "align",
    "alt",
    "border",
    "cellpadding",
    "cellspacing",
    "class",
    "clear",
    "colspan",
    "datetime",
    "dir",
    "face",
    "height",
    "hspace",
    "id",
    "lang",
    "nowrap",
    "reversed",
    "rowspan",
    "size",
    "span",
    "start",
    "title",
    "type",
    "valign",
    "value",
    "vspace",
    "width",
];

/// Attributes that set colors.
const COLORS: &[&str] = &["bgcolor", "color"];

fn is(list: &[&str], name: &str) -> bool {
    list.contains(&name)
}

/// Whether a tag is left out with everything inside it.
pub(crate) fn is_dropped(name: &str) -> bool {
    name == "style" || is(DROPPED, name)
}

fn write_html(shown: &mut Shown, text: &str, pictures: &mut Pictures) {
    let html = Html::parse_document(text);
    let sheets: Vec<String> = html
        .tree
        .nodes()
        .filter(|node| matches!(node.value(), Node::Element(element) if element.name() == "style"))
        .map(|node| {
            let css: String = node
                .children()
                .filter_map(|child| child.value().as_text().map(|text| text.to_string()))
                .collect();
            sheet(&css, pictures.quoted.as_deref())
        })
        .collect();
    let styled = sheets.iter().any(|css| has_color(css)) || sets_colors(&html);
    shown.styled |= styled;
    for css in sheets.iter().filter(|css| !css.is_empty()) {
        // `sheet` leaves no `<`, so this can't end early.
        let _ = write!(shown.html, "<style>{css}</style>");
    }
    // What a quote quotes itself stays open in it.
    let folded = match pictures.quoted {
        None => quoted_end(&html),
        Some(_) => None,
    };

    // How deep inside left-out tags the walk is, and what closes each open
    // tag that was written.
    let mut dropped = 0usize;
    let mut depth = 0usize;
    for edge in html.tree.root().traverse() {
        if shown.html.len() > MAX_PAGE {
            return;
        }
        match edge {
            Edge::Open(node) => match node.value() {
                Node::Text(text) if dropped == 0 => escape_into(&mut shown.html, text),
                Node::Element(element) => {
                    let name = element.name();
                    if is_dropped(name) {
                        dropped += 1;
                    }
                    depth += 1;
                    if dropped > 0 || depth > MAX_DEPTH {
                        continue;
                    }
                    if folded == Some(node.id()) {
                        shown.html.push_str("<details><summary>•••</summary>");
                    }
                    open_tag(shown, element, styled, pictures);
                }
                _ => {}
            },
            Edge::Close(node) => {
                if let Node::Element(element) = node.value() {
                    let name = element.name();
                    if dropped == 0 && depth <= MAX_DEPTH {
                        if let Some(tag) = written_as(name)
                            && !is(EMPTY, tag)
                        {
                            let _ = write!(shown.html, "</{tag}>");
                        }
                        if folded == Some(node.id()) {
                            shown.html.push_str("</details>");
                        }
                    }
                    depth -= 1;
                    if is_dropped(name) {
                        dropped -= 1;
                    }
                }
            }
        }
    }
}

/// The tag `name` is written as, if it is at all. The body's colors still
/// count, so it becomes a block of its own.
fn written_as(name: &str) -> Option<&str> {
    match name {
        "body" => Some("div"),
        name => is(TAGS, name).then_some(name),
    }
}

fn open_tag(shown: &mut Shown, element: &Element, styled: bool, pictures: &mut Pictures) {
    let name = element.name();
    let Some(tag) = written_as(name) else { return };
    let mut attributes = String::new();
    if tag == "img" {
        let address = element.attr("src").unwrap_or_default().trim();
        let own = content_id(address).and_then(|id| pictures.by_id.get(&id).copied());
        match own {
            Some(part) => {
                let _ = write!(attributes, " src=\"{}\"", pictures.address(part));
            }
            None if is_picture_data(address) => {
                let _ = write!(attributes, " src=\"{}\"", escaped(address));
            }
            None if let Some(remote) = pictures.remote(address) => {
                let _ = write!(attributes, " src=\"{}\"", escaped(&remote));
            }
            None => {
                // What the sender wrote for when it isn't shown. One that's
                // a pixel big only tells the sender it was opened.
                let alt = element.attr("alt").unwrap_or_default().trim();
                if !alt.is_empty() {
                    let _ = write!(
                        shown.html,
                        "<span class=\"left-out\">{}</span>",
                        escaped(alt)
                    );
                }
                return;
            }
        }
    }
    let mut style = element.attr("style").map(str::to_owned).unwrap_or_default();
    for (attribute, value) in element.attrs() {
        if is(ATTRIBUTES, attribute) || (styled && is(COLORS, attribute)) {
            // The tag the body becomes has no colors of this kind.
            match (name, attribute) {
                ("body", "bgcolor") => {
                    style.insert_str(0, &format!("background-color:{value};"));
                }
                _ => {
                    let _ = write!(attributes, " {attribute}=\"{}\"", escaped(value));
                }
            }
        }
    }
    let style = declarations(&style, styled);
    if !style.is_empty() {
        let _ = write!(attributes, " style=\"{}\"", escaped(&style));
    }
    if tag == "a"
        && let Some(address) = element.attr("href").and_then(link)
    {
        let _ = write!(
            attributes,
            " href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\"",
            escaped(address)
        );
    }
    let _ = write!(shown.html, "<{tag}{attributes}>");
}

/// An address a message can link to: a web page, an email address, or a
/// phone number.
fn link(address: &str) -> Option<&str> {
    let address = address.trim();
    let (scheme, _) = address.split_once(':')?;
    ["http", "https", "mailto", "tel"]
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known))
        .then_some(address)
}

/// Whether `address` holds a picture itself.
fn is_picture_data(address: &str) -> bool {
    address
        .split_once(':')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("data"))
        .and_then(|(_, rest)| rest.split_once([';', ',']))
        .is_some_and(|(kind, _)| picture_type(kind.trim()).is_some())
}

/// Whether the message has a color of its own, apart from black on white,
/// which programs write without anyone choosing it.
fn sets_colors(html: &Html) -> bool {
    html.tree.nodes().any(|node| {
        let Node::Element(element) = node.value() else {
            return false;
        };
        element.attrs().any(|(attribute, value)| match attribute {
            "bgcolor" | "color" => !is_default(value),
            "style" => split(value, ';').any(|declaration| {
                declaration.split_once(':').is_some_and(|(name, value)| {
                    is_color(&name.trim().to_ascii_lowercase()) && !is_default(value)
                })
            }),
            _ => false,
        })
    })
}

/// Whether a style's property sets a color that has to suit the one behind
/// it or in front of it.
fn is_color(property: &str) -> bool {
    property == "color" || property.starts_with("background")
}

/// Black, white, or no color at all.
fn is_default(value: &str) -> bool {
    let value: String = value
        .to_ascii_lowercase()
        .replace("!important", "")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    matches!(
        value.as_str(),
        "" | "black"
            | "white"
            | "#000"
            | "#fff"
            | "#000000"
            | "#ffffff"
            | "rgb(0,0,0)"
            | "rgb(255,255,255)"
            | "windowtext"
            | "window"
            | "transparent"
            | "initial"
            | "inherit"
            | "none"
            | "auto"
            | "currentcolor"
    )
}

fn has_color(css: &str) -> bool {
    css.contains("color:") || css.contains("background:")
}

/// The message someone replied to, when it's the last thing in the text.
/// It's folded away, as the conversation already shows it. One they wrote
/// under, or forwarded, stays.
fn quoted_end(html: &Html) -> Option<NodeId> {
    let mut quote = None;
    let mut inside: Option<NodeId> = None;
    let mut before = false;
    let mut dropped = 0usize;
    for edge in html.tree.root().traverse() {
        match edge {
            Edge::Open(node) => match node.value() {
                Node::Text(text) if dropped == 0 && inside.is_none() => {
                    if !text.trim().is_empty() {
                        before = true;
                        quote = None;
                    }
                }
                Node::Element(element) => {
                    let name = element.name();
                    if is_dropped(name) {
                        dropped += 1;
                    } else if inside.is_none() {
                        if name == "img" {
                            before = true;
                            quote = None;
                        } else if before && is_quote(element) {
                            inside = Some(node.id());
                            quote = quote.or(Some(node.id()));
                        }
                    }
                }
                _ => {}
            },
            Edge::Close(node) => {
                if inside == Some(node.id()) {
                    inside = None;
                }
                if let Node::Element(element) = node.value()
                    && (element.name() == "style" || is(DROPPED, element.name()))
                {
                    dropped -= 1;
                }
            }
        }
    }
    let quote = quote?;
    let start: String = html
        .tree
        .get(quote)?
        .descendants()
        .filter_map(|node| node.value().as_text().map(|text| text.to_string()))
        .collect::<String>()
        .trim_start()
        .chars()
        .take(3)
        .collect();
    (start != "---").then_some(quote)
}

fn is_quote(element: &Element) -> bool {
    let cited = element.name() == "blockquote"
        && element
            .attr("type")
            .is_some_and(|kind| kind.eq_ignore_ascii_case("cite"));
    cited
        || element
            .classes()
            .any(|class| ["gmail_quote", "yahoo_quoted", "protonmail_quote"].contains(&class))
}

// Styles.

/// A style sheet without rules that fetch anything. Rules for dark screens
/// go too, since a message with colors is always shown on white.
/// In a quote, they reach only what's in it.
fn sheet(css: &str, quote: Option<&str>) -> String {
    let css = without_comments(css).replace("<!--", "").replace("-->", "");
    let mut out = String::new();
    write_rules(&mut out, &css, quote, 0);
    out
}

/// `selectors`, for what's in the quote called `name` only.
fn within(selectors: &str, name: &str) -> String {
    let selectors: Vec<String> = split(selectors, ',')
        .map(|selector| {
            let selector = selector.trim();
            // The quote stands for the whole page it was.
            let rest = ["html", "body"]
                .iter()
                .find_map(|root| selector.strip_prefix(root))
                .filter(|rest| {
                    !rest.starts_with(|c: char| c.is_alphanumeric() || c == '-' || c == '_')
                });
            match rest {
                Some(rest) => format!(".q{name}{rest}"),
                None => format!(".q{name} {selector}"),
            }
        })
        .collect();
    selectors.join(",")
}

fn write_rules(out: &mut String, css: &str, quote: Option<&str>, depth: usize) {
    let mut rest = css;
    while let Some(open) = find(rest, &['{', ';']) {
        if rest[open..].starts_with(';') {
            // Such as `@import`.
            rest = &rest[open + 1..];
            continue;
        }
        let rule = rest[..open].trim();
        let inner = &rest[open + 1..];
        let end = closing(inner);
        let inside = &inner[..end];
        rest = inner.get(end + 1..).unwrap_or_default();
        let lower = rule.to_ascii_lowercase();
        if rule.contains(['<', '\\']) {
            continue;
        }
        if let Some(query) = lower.strip_prefix("@media") {
            if depth < 4 && !query.contains("prefers-color-scheme") {
                let _ = write!(out, "{rule}{{");
                write_rules(out, inside, quote, depth + 1);
                out.push('}');
            }
        } else if !rule.is_empty() && !rule.starts_with('@') {
            let kept = declarations(inside, true);
            if !kept.is_empty() {
                let rule = match quote {
                    Some(name) => &within(rule, name),
                    None => rule,
                };
                let _ = write!(out, "{rule}{{{kept}}}");
            }
        }
    }
}

/// Where the block that starts `css` ends.
fn closing(css: &str) -> usize {
    let mut depth = 0usize;
    let mut quote = None;
    for (at, c) in css.char_indices() {
        match (quote, c) {
            (Some(open), c) if c == open => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '{') => depth += 1,
            (None, '}') if depth == 0 => return at,
            (None, '}') => depth -= 1,
            _ => {}
        }
    }
    css.len()
}

fn without_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        rest = match rest[start + 2..].find("*/") {
            Some(end) => &rest[start + 2 + end + 2..],
            None => "",
        };
    }
    out.push_str(rest);
    out
}

/// The first of `wanted` in `css` outside quotes and parentheses.
fn find(css: &str, wanted: &[char]) -> Option<usize> {
    let mut quote = None;
    let mut depth = 0usize;
    for (at, c) in css.char_indices() {
        match (quote, c) {
            (Some(open), c) if c == open => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth = depth.saturating_sub(1),
            (None, c) if depth == 0 && wanted.contains(&c) => return Some(at),
            _ => {}
        }
    }
    None
}

/// `css` cut at each `at` that's outside quotes and parentheses.
fn split(css: &str, at: char) -> impl Iterator<Item = &str> {
    let mut rest = Some(css);
    std::iter::from_fn(move || {
        let text = rest?;
        match find(text, &[at]) {
            Some(end) => {
                rest = Some(&text[end + at.len_utf8()..]);
                Some(&text[..end])
            }
            None => {
                rest = None;
                Some(text)
            }
        }
    })
}

/// Anything in a value that could name an address, or hide one.
const FETCHES: &[&str] = &[
    "url(",
    "image(",
    "image-set(",
    "src(",
    "expression(",
    "javascript:",
    "\\",
    "<",
    "@",
    "{",
    "}",
];

/// Properties that move things out of their place, or run things in very
/// old browsers.
const REFUSED: &[&str] = &["position", "behavior", "-moz-binding"];

/// A style's declarations that can't fetch anything, and colors only with
/// `colors`.
fn declarations(css: &str, colors: bool) -> String {
    let mut out = String::new();
    for declaration in split(&without_comments(css), ';') {
        let Some((name, value)) = declaration.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        let lower = value.to_ascii_lowercase();
        // The frame is as tall as the message, so a height that follows the
        // frame's would grow without end.
        let follows_frame = ["vh", "vmin", "vmax", "vb"]
            .iter()
            .any(|unit| has_unit(&lower, unit));
        if name.is_empty()
            || value.is_empty()
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            || is(REFUSED, &name)
            || FETCHES.iter().any(|fetch| lower.contains(fetch))
            || follows_frame
            || (!colors && is_color(&name))
        {
            continue;
        }
        if !out.is_empty() {
            out.push(';');
        }
        let _ = write!(out, "{name}:{value}");
    }
    out
}

/// Whether `value` has a number with `unit`, such as `100vh`.
fn has_unit(value: &str, unit: &str) -> bool {
    value
        .match_indices(unit)
        .any(|(at, _)| value[..at].ends_with(|c: char| c.is_ascii_digit()))
}

// Plain text.

/// `folds` is whether the quoted end folds away.
fn write_text(shown: &mut Shown, part: &MessagePart<'_>, folds: bool) {
    let Some(text) = part.text() else { return };
    let kind = part.content_type();
    let attribute = |name| kind.as_ref().and_then(|kind| kind.attribute(name));
    let flowed = attribute("format").is_some_and(|it| it.eq_ignore_ascii_case("flowed"));
    let joined = attribute("delsp").is_some_and(|it| it.eq_ignore_ascii_case("yes"));
    let lines = match flowed {
        true => reflowed(&text, joined),
        false => text.lines().map(quote_depth).collect(),
    };
    // The quoted end folds away, with the line above it that says whose
    // it is.
    let mut end = lines.len();
    while end > 0 && (lines[end - 1].0 > 0 || lines[end - 1].1.trim().is_empty()) {
        end -= 1;
    }
    let has_quote = folds && lines[end..].iter().any(|(depth, _)| *depth > 0);
    let mut fold = None;
    if has_quote {
        let mut start = end;
        if start > 0 && lines[start - 1].1.trim_end().ends_with(':') {
            start -= 1;
            // Such as "On Sunday, Kim" and "wrote:" on two lines.
            while start > 0 && end - start < 3 && !lines[start - 1].1.trim().is_empty() {
                start -= 1;
            }
        }
        if lines[..start]
            .iter()
            .any(|(_, line)| !line.trim().is_empty())
        {
            fold = Some(start);
        }
    }

    let out = &mut shown.html;
    out.push_str("<div class=\"plain-text\">");
    let mut depth = 0;
    for (at, (quoted, line)) in lines.iter().enumerate() {
        if fold == Some(at) {
            for _ in 0..depth {
                out.push_str("</blockquote>");
            }
            depth = 0;
            out.push_str("<details><summary>•••</summary>");
        }
        let quoted = (*quoted).min(MAX_QUOTES);
        let same = depth == quoted;
        while depth < quoted {
            out.push_str("<blockquote>");
            depth += 1;
        }
        while depth > quoted {
            out.push_str("</blockquote>");
            depth -= 1;
        }
        if at > 0 && same && fold != Some(at) {
            out.push('\n');
        }
        write_line(out, line);
    }
    for _ in 0..depth {
        out.push_str("</blockquote>");
    }
    if fold.is_some() {
        out.push_str("</details>");
    }
    out.push_str("</div>");
}

/// The deepest a quote in plain text nests.
const MAX_QUOTES: usize = 20;

/// How many quotes a line is in, by its `>`s, and the rest of it.
fn quote_depth(line: &str) -> (usize, String) {
    let mut depth = 0;
    let mut rest = line;
    loop {
        match rest.strip_prefix('>') {
            Some(after) => {
                depth += 1;
                rest = after;
            }
            // `> >` is two.
            None if depth > 0 && rest.starts_with(" >") => rest = &rest[1..],
            None => break,
        }
    }
    if depth > 0 {
        rest = rest.strip_prefix(' ').unwrap_or(rest);
    }
    (depth, rest.to_owned())
}

/// Puts back together lines a program wrapped for sending (RFC 3676): one
/// that ends with a space goes on in the next.
fn reflowed(text: &str, joined: bool) -> Vec<(usize, String)> {
    let mut lines: Vec<(usize, String)> = Vec::new();
    let mut goes_on = false;
    for line in text.lines() {
        let quoted = line.len() - line.trim_start_matches('>').len();
        let line = &line[quoted..];
        let line = line.strip_prefix(' ').unwrap_or(line);
        let signature = line == "-- ";
        let soft = line.ends_with(' ') && !signature;
        let kept = match soft && joined {
            true => &line[..line.len() - 1],
            false => line,
        };
        match lines.last_mut() {
            Some((depth, last)) if goes_on && *depth == quoted && !signature => last.push_str(kept),
            _ => lines.push((quoted, kept.to_owned())),
        }
        goes_on = soft;
    }
    lines
}

/// Writes a line of text, with its web and email addresses as links.
fn write_line(out: &mut String, line: &str) {
    let mut rest = line;
    while !rest.is_empty() {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let (word, after) = rest.split_at(end);
        write_word(out, word);
        let spaces = after.len() - after.trim_start().len();
        escape_into(out, &after[..spaces]);
        rest = &after[spaces..];
    }
}

fn write_word(out: &mut String, word: &str) {
    let start = word
        .find(|c: char| !matches!(c, '(' | '<' | '[' | '"' | '\''))
        .unwrap_or(word.len());
    let (before, inner) = word.split_at(start);
    let mut end = inner.len();
    loop {
        let kept =
            inner[..end].trim_end_matches(['.', ',', ';', ':', '!', '?', '>', ']', '"', '\'']);
        // A closing parenthesis belongs to an address that opens one.
        let kept = match kept.strip_suffix(')') {
            Some(less) if !less.contains('(') => less,
            _ => kept,
        };
        if kept.len() == end {
            break;
        }
        end = kept.len();
    }
    let (address, after) = inner.split_at(end);
    let lower = address.to_ascii_lowercase();
    let target = if lower.starts_with("http://") || lower.starts_with("https://") {
        (lower.len() > "https://".len()).then(|| address.to_owned())
    } else if lower.starts_with("www.") && lower.len() > 6 {
        Some(format!("https://{address}"))
    } else {
        is_email(address).then(|| format!("mailto:{address}"))
    };
    escape_into(out, before);
    match target {
        Some(target) => {
            let _ = write!(
                out,
                "<a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a>",
                escaped(&target),
                escaped(address)
            );
        }
        None => escape_into(out, address),
    }
    escape_into(out, after);
}

fn is_email(text: &str) -> bool {
    text.split_once('@').is_some_and(|(name, domain)| {
        !name.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c))
            && domain
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '.')
    })
}

fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    escape_into(&mut out, text);
    out
}

fn escape_into(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\0' => {}
            c => out.push(c),
        }
    }
}

/// Answers [`COMMAND`]: writes the contents of the message on standard input
/// as JSON. Returns the exit code.
pub fn main(mut args: impl Iterator<Item = std::ffi::OsString>) -> i32 {
    let with_pictures = args.next().is_some_and(|arg| arg == WITH_PICTURES);
    crate::message::answer(|contents| {
        let shown = show(contents, with_pictures).ok_or("it can't be shown")?;
        Ok(serde_json::to_vec(&shown).expect("a page is JSON"))
    })
}

/// Answers [`QUOTE_COMMAND`]: writes the message on standard input for
/// quoting, as JSON. Returns the exit code.
pub fn quote_main(mut args: impl Iterator<Item = std::ffi::OsString>) -> i32 {
    let name = args
        .next()
        .and_then(|name| name.into_string().ok())
        .filter(|name| name.len() == 32 && name.bytes().all(|b| b.is_ascii_alphanumeric()));
    let forward = args.next().is_some_and(|arg| arg == FORWARD);
    crate::message::answer(|contents| {
        let name = name.ok_or("the quote has no name")?;
        let quoted = quote(contents, &name, forward).ok_or("it can't be quoted")?;
        Ok(serde_json::to_vec(&quoted).expect("a quote is JSON"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn html(body: &str) -> Shown {
        show(
            format!("Content-Type: text/html; charset=utf-8\r\n\r\n{body}").as_bytes(),
            false,
        )
        .unwrap()
    }

    fn text(headers: &str, body: &str) -> String {
        let message = format!("Content-Type: text/plain; charset=utf-8{headers}\r\n\r\n{body}");
        show(message.as_bytes(), false).unwrap().html
    }

    /// Everything here tries to run or fetch something.
    #[test]
    fn nothing_that_runs_or_fetches_gets_through() {
        for hostile in [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "<img src='https://spy.example/p.gif'>",
            "<img srcset='https://spy.example/p.gif 2x'>",
            "<picture><source srcset='//spy.example/p'><img src='//spy.example/p'></picture>",
            "<a href='javascript:alert(1)'>a</a>",
            "<a href=' jAvAscript:alert(1)'>a</a>",
            "<a href='java\nscript:alert(1)'>a</a>",
            "<a href='data:text/html,<script>alert(1)</script>'>a</a>",
            "<svg><script>alert(1)</script><image href='//spy.example/p'/></svg>",
            "<math><mtext><style><img src=x onerror=alert(1)></style></mtext></math>",
            "<iframe src='https://spy.example'></iframe>",
            "<object data='https://spy.example'></object><embed src='//spy.example'>",
            "<link rel=stylesheet href='https://spy.example/a.css'>",
            "<meta http-equiv=refresh content='0;url=https://spy.example'>",
            "<base href='https://spy.example/'>",
            "<form action='https://spy.example'><input name=a><button>Go</button></form>",
            "<div style='background:url(https://spy.example/p)'>a</div>",
            "<div style='background:u\\72l(https://spy.example/p)'>a</div>",
            "<div style='background:u/**/rl(https://spy.example/p)'>a</div>",
            "<div style=\"background-image:image-set('https://spy.example/p' 1x)\">a</div>",
            "<table background='https://spy.example/p'><tr><td>a</table>",
            "<style>@import 'https://spy.example/a.css';p{color:red}</style>",
            "<style>@font-face{font-family:a;src:url(https://spy.example/f)}</style>",
            "<style>p{background:url('https://spy.example/p')}</style>",
            "<style>p{color:red}</style ><script>alert(1)</script>",
            "<style></sty</style><img src=x onerror=alert(1)>",
            "<noscript><p title='</noscript><img src=x onerror=alert(1)>'></noscript>",
            "<textarea></textarea><img src=x onerror=alert(1)></textarea>",
            "<video src='https://spy.example/v' poster='//spy.example/p'></video>",
            "<body onload=alert(1) background='https://spy.example/p'>a</body>",
            "<a ping='https://spy.example'>a</a>",
            "<template><img src='https://spy.example/p'></template>",
            "<p title='\"><img src=https://spy.example onerror=alert(1)>'>a</p>",
        ] {
            let shown = html(hostile);
            // Read back as a browser would, only known tags are left, with
            // none of the attributes that run or fetch.
            let page = Html::parse_document(&shown.html);
            for node in page.tree.nodes() {
                let Node::Element(element) = node.value() else {
                    continue;
                };
                let name = element.name();
                assert!(
                    is(TAGS, name) || ["html", "head", "body", "style"].contains(&name),
                    "{hostile} left <{name}>: {}",
                    shown.html
                );
                for (attribute, value) in element.attrs() {
                    assert!(
                        is(ATTRIBUTES, attribute)
                            || is(COLORS, attribute)
                            || ["style", "href", "src", "target", "rel"].contains(&attribute),
                        "{hostile} left {attribute}: {}",
                        shown.html
                    );
                    if attribute != "title" {
                        assert!(!value.contains("spy.example"), "{hostile}: {}", shown.html);
                        assert!(!value.contains("alert"), "{hostile}: {}", shown.html);
                    }
                }
                if name == "style" {
                    let css: String = node
                        .children()
                        .filter_map(|child| child.value().as_text().map(|text| text.to_string()))
                        .collect();
                    assert!(!css.contains("spy"), "{hostile}: {css}");
                }
            }
        }
    }

    #[test]
    fn keeps_what_a_message_looks_like() {
        let shown = html(
            "<style>/* a */ .b { color: #c00; background: url(x) } @media (max-width:600px)\
             { .b { width: 100% !important } } @media (prefers-color-scheme: dark)\
             { .b { color: #fff } }</style>\
             <p class=b style=\"margin: 0; font-family: 'Segoe UI', sans-serif\">Hi &amp; bye</p>\
             <a href='https://example.com/?a=1&amp;b=2'>link</a>",
        );
        assert_eq!(
            shown.html,
            "<style>.b{color:#c00}@media (max-width:600px){.b{width:100% !important}}</style>\
             <div><p class=\"b\" style=\"margin:0;font-family:'Segoe UI', sans-serif\">Hi &amp; bye</p>\
             <a href=\"https://example.com/?a=1&amp;b=2\" target=\"_blank\" rel=\"noopener noreferrer\">\
             link</a></div>"
        );
        assert!(shown.styled);
    }

    #[test]
    fn black_on_white_is_nobodys_choice() {
        let plain = html(
            "<body bgcolor='#FFFFFF'><div style='color: rgb(0, 0, 0); font-size: 12pt; \
             background: white'>Hi</div></body>",
        );
        assert!(!plain.styled);
        assert_eq!(
            plain.html,
            "<div><div style=\"font-size:12pt\">Hi</div></div>"
        );
        let chosen = html("<body bgcolor='#eeeeee'><font color=red>Hi</font></body>");
        assert!(chosen.styled);
        assert_eq!(
            chosen.html,
            "<div style=\"background-color:#eeeeee\"><font color=\"red\">Hi</font></div>"
        );
    }

    #[test]
    fn counts_pictures_it_leaves_out() {
        let shown = html("<img src='https://a.example/1.png' alt='Our logo'><img src='//b/2'>");
        assert_eq!(shown.blocked, 2);
        assert_eq!(
            shown.html,
            "<div><span class=\"left-out\">Our logo</span></div>"
        );
        // One inside the message needs nobody else.
        let own = html("<img src='data:image/png;base64,aGk='><img src='data:image/svg+xml,a'>");
        assert_eq!(own.blocked, 0);
        assert_eq!(
            own.html,
            "<div><img src=\"data:image/png;base64,aGk=\"></div>"
        );
    }

    #[test]
    fn shows_the_messages_own_pictures() {
        let shown = show(
            b"Content-Type: multipart/related; boundary=b\r\n\r\n\
              --b\r\nContent-Type: text/html\r\n\r\n\
              <p><img src=\"cid:one%40x\" width=40><img src=\"cid:gone\"></p>\r\n\
              --b\r\nContent-Type: image/png\r\nContent-ID: <one@x>\r\n\r\nPNG\r\n--b--\r\n",
            false,
        )
        .unwrap();
        assert_eq!(
            shown.html.trim(),
            "<div><p><img src=\"parts/2?show=1\" width=\"40\"></p>\n</div>"
                .replace("\n</div>", "</div>")
        );
        assert_eq!(shown.blocked, 0);
    }

    #[test]
    fn folds_the_quoted_end_away() {
        let reply = html(
            "<div>Yes!</div><div class=gmail_quote>On Sunday, Kim wrote:\
             <blockquote>Shall we?</blockquote></div><br>",
        );
        assert_eq!(
            reply.html,
            "<div><div>Yes!</div><details><summary>•••</summary><div class=\"gmail_quote\">\
             On Sunday, Kim wrote:<blockquote>Shall we?</blockquote></div></details><br></div>"
        );
        for stays in [
            // Answers under the quote.
            "<blockquote type=cite>Shall we?</blockquote><p>Yes!</p>",
            "<p>Hi</p><blockquote type=cite>Shall we?</blockquote><p>Yes!</p>",
            // Nothing but the quote, and a forwarded message.
            "<div class=gmail_quote>Shall we?</div>",
            "<p>See below</p><div class=gmail_quote>---------- Forwarded message</div>",
        ] {
            assert!(!html(stays).html.contains("<details>"), "{stays}");
        }
    }

    #[test]
    fn writes_plain_text() {
        assert_eq!(
            text(
                "",
                "Hi <Sam>,\r\n\r\nSee https://example.com/a_(b)?c=1&d=2. Or\r\n\
                 (www.example.org), or ask kim@example.com!\r\n"
            ),
            "<div class=\"plain-text\">Hi &lt;Sam&gt;,\n\nSee \
             <a href=\"https://example.com/a_(b)?c=1&amp;d=2\" target=\"_blank\" \
             rel=\"noopener noreferrer\">https://example.com/a_(b)?c=1&amp;d=2</a>. Or\n\
             (<a href=\"https://www.example.org\" target=\"_blank\" rel=\"noopener noreferrer\">\
             www.example.org</a>), or ask <a href=\"mailto:kim@example.com\" target=\"_blank\" \
             rel=\"noopener noreferrer\">kim@example.com</a>!</div>"
        );
        assert_eq!(
            text(
                "",
                "Yes!\r\n\r\nOn Sunday, Kim wrote:\r\n> Shall we?\r\n> > Maybe\r\n"
            ),
            "<div class=\"plain-text\">Yes!\n<details><summary>•••</summary>On Sunday, Kim wrote:\
             <blockquote>Shall we?<blockquote>Maybe</blockquote></blockquote></details></div>"
        );
        // Wrapped for sending, and put back.
        assert_eq!(
            text("; format=flowed", "One long \r\nline.\r\nAnother.\r\n"),
            "<div class=\"plain-text\">One long line.\nAnother.</div>"
        );
    }

    #[test]
    fn odd_styles_and_deep_nesting_dont_stop_it() {
        for odd in [
            "<style>}}}{{{;;;@media{@media{a{</style>",
            "<p style=\"';\\'(((;:;:\">a",
            "<p style='height:100vh;width:50%'>a",
        ] {
            let _ = html(odd);
        }
        assert!(
            !html("<p style='height:100vh;width:50%'>a")
                .html
                .contains("vh")
        );
        let deep = "<div>".repeat(2000) + "deep";
        assert!(html(&deep).html.contains("deep"));
    }

    #[test]
    fn quotes_a_message_to_go_in_another() {
        let name = "0123456789abcdef0123456789abcdef";
        let message = b"Content-Type: multipart/related; boundary=b\r\n\r\n\
              --b\r\nContent-Type: text/html\r\n\r\n\
              <style>body, p > a:is(b, i) {color: red} @media print {body.x b {color: blue}}</style>\
              <p>Look <img src='cid:a@x'><img src='https://example.com/t.gif' alt='Logo'></p>\
              <script>alert(1)</script>\
              <blockquote type=cite>Before</blockquote>\r\n\
              --b\r\nContent-Type: image/png\r\nContent-ID: <a@x>\r\n\r\na\r\n\
              --b\r\nContent-Type: image/png\r\nContent-ID: <b@x>\r\n\r\nb\r\n--b--\r\n";
        let quoted = quote(message, name, false).unwrap();
        assert_eq!(quoted.pictures, [(2, format!("p2.{name}@accordion"))]);
        // Its styles stay in it, and nothing in it folds, runs, or fetches.
        assert_eq!(
            quoted.html,
            format!(
                "<div class=\"q{name}\"><style>.q{name},.q{name} p > a:is(b, i){{color:red}}\
                 @media print{{.q{name}.x b{{color:blue}}}}</style><div><p>Look \
                 <img src=\"cid:p2.{name}@accordion\"><span class=\"left-out\">Logo</span></p>\
                 <blockquote type=\"cite\">Before</blockquote></div></div>"
            )
        );
        assert!(quoted.text.contains("Look"), "{}", quoted.text);
        // A forward keeps the picture from the internet where it is.
        let forwarded = quote(message, name, true).unwrap();
        assert!(
            forwarded
                .html
                .contains("<img src=\"https://example.com/t.gif\" alt=\"Logo\">"),
            "{}",
            forwarded.html
        );
    }

    #[test]
    fn shows_pictures_from_the_internet_through_the_server() {
        let body = "<img src='https://a.example/1.png' alt='Logo' width=60>\
                    <img src='//b.example/2.gif'><img src=' https://a.example/1.png '>\
                    <img src='http://c.example/3'><img src='https:///nohost'>\
                    <img src='javascript:alert(1)'><img src='ftp://d.example/4'>\
                    <img src='https://e.example/a\"onerror=\"alert(1)'>";
        let message = format!("Content-Type: text/html; charset=utf-8\r\n\r\n{body}");
        let hidden = show(message.as_bytes(), false).unwrap();
        assert_eq!(hidden.blocked, 4);
        assert!(hidden.remote.is_empty());
        assert!(!hidden.html.contains("<img"), "{}", hidden.html);

        let shown = show(message.as_bytes(), true).unwrap();
        // The same address twice is one picture, and only web addresses with
        // a name count.
        assert_eq!(
            shown.remote,
            [
                "https://a.example/1.png",
                "https://b.example/2.gif",
                "http://c.example/3",
                "https://e.example/a\"onerror=\"alert(1)",
            ]
        );
        assert_eq!(shown.blocked, 0);
        assert_eq!(
            shown.html,
            "<div><img src=\"pictures/0\" alt=\"Logo\" width=\"60\">\
             <img src=\"pictures/1\"><img src=\"pictures/0\"><img src=\"pictures/2\">\
             <img src=\"pictures/3\"></div>"
        );
        // Styles still fetch nothing.
        let styled = "Content-Type: text/html\r\n\r\n<div style='background:url(https://a.example/p)'>a</div>";
        let styled = show(styled.as_bytes(), true).unwrap();
        assert!(styled.remote.is_empty());
        assert!(!styled.html.contains("a.example"), "{}", styled.html);
    }
}
