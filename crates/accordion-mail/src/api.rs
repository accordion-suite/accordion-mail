//! Mail's JSON API, at `/api/mail`, for the web app. Everything is the
//! signed-in person's own: someone else's message or label is "not found".
//!
//! A list is named by the mailbox it shows: `inbox`, `drafts`, `sent`,
//! `archive`, `spam`, `trash`, `starred`, `all` (everything but Trash and
//! Spam), or a label's ID.

mod accounts;
mod aliases;
mod bell;
mod domains;
mod filter;
mod receiving;
mod relay;
mod reports;
mod rules;
mod setup;
mod tabs;
pub(crate) mod writing;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use accordion_core::events::Events;
use accordion_core::identity::Identity;
use accordion_core::storage::{self, Storage};
use accordion_core::texts::Words;
use accordion_core::thumbnails::Thumbnails;
use accordion_module::auth::actor;
use accordion_module::{ApiError, Authenticated, Internet};
use accordion_types::{MailboxId, MessageId, ThreadId, UserId};
use axum::extract::{FromRef, Path, Query, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_NONE_MATCH,
    REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::addresses::Addresses;
use crate::conversations::{Change, Chosen, Conversation, MAX_CHANGED, Place, View, Was};
use crate::message::{Attachment, PART_COMMAND, Person, Read};
use crate::queue::{Undelivered, Waits};
use crate::search::{Found, Wanted, Who};
use crate::show::{self, Shown, picture_type};
use crate::store::{Error, Flag, Message, Reading, Role, Store};
use crate::tabs::Tab;

/// How many conversations a page of a list has.
const PAGE: usize = 50;

/// The most people a row in Sent names.
const MAX_TO: usize = 20;

/// How many messages are read for browsers at once, over everyone. Each can
/// take as much memory as the largest message.
const READS: usize = 4;

#[derive(Clone)]
pub(crate) struct MailState {
    pub identity: Identity,
    pub storage: Storage,
    pub thumbnails: Thumbnails,
    pub store: Store,
    pub addresses: Addresses,
    pub events: Events,
    pub internet: Arc<dyn Internet>,
    pub reads: Arc<Semaphore>,
    /// Listens for mail while there's a domain.
    pub ears: crate::incoming::Ears,
    /// Pictures from the internet, fetched for readers.
    pub pictures: crate::pictures::Pictures,
    /// Profiles for Apple devices, waiting for their one download.
    pub profiles: crate::setup::Profiles,
    /// Has mail apps' records looked at again, such as when a domain's
    /// mail starts or stops coming here.
    pub refind: Arc<tokio::sync::Notify>,
}

impl MailState {
    pub(crate) fn new(
        services: &accordion_module::Services,
        store: Store,
        addresses: Addresses,
        ears: crate::incoming::Ears,
    ) -> Self {
        Self {
            identity: services.identity.clone(),
            storage: services.storage.clone(),
            thumbnails: services.thumbnails.clone(),
            store,
            addresses,
            events: services.events.clone(),
            internet: services.internet.clone(),
            reads: Arc::new(Semaphore::new(READS)),
            ears,
            pictures: crate::pictures::Pictures::new(services.internet.clone()),
            profiles: crate::setup::Profiles::default(),
            refind: Arc::default(),
        }
    }
}

impl FromRef<MailState> for Identity {
    fn from_ref(state: &MailState) -> Self {
        state.identity.clone()
    }
}

pub(crate) fn routes(state: MailState) -> Router {
    Router::new()
        .route("/mailboxes", get(mailboxes))
        .route("/labels", post(make_label))
        .route("/labels/{id}", patch(rename_label).delete(delete_label))
        .route("/conversations", get(conversations))
        .route("/conversations/{id}", get(conversation))
        .route("/changes", post(change))
        .route("/changes/undo", post(undo))
        .route("/trash", delete(empty_trash))
        .route("/spam", delete(empty_spam))
        .route("/messages/{id}/page", get(page))
        .route("/messages/{id}/pictures/{place}", get(picture))
        .route("/messages/{id}/original", get(original))
        .route("/messages/{id}/parts/{part}", get(part))
        .route("/messages/{id}/parts/{part}/save", post(save_part))
        .merge(writing::routes())
        .merge(bell::routes())
        .merge(domains::routes())
        .merge(receiving::routes())
        .merge(relay::routes())
        .merge(reports::routes())
        .merge(filter::routes())
        .merge(tabs::routes())
        .merge(accounts::routes())
        .merge(aliases::routes())
        .merge(rules::routes())
        .merge(setup::routes())
        .with_state(state)
}

impl From<Error> for ApiError {
    fn from(err: Error) -> Self {
        let status = match err {
            Error::NotFound
            | Error::NoMailbox
            | Error::NoDraft
            | Error::NoDomain
            | Error::NoAlias
            | Error::NoRule
            | Error::NoForward => StatusCode::NOT_FOUND,
            Error::LabelName
            | Error::TooManyPeople
            | Error::AddressName
            | Error::AddressReserved(_)
            | Error::Rule(_)
            | Error::WrongCode(_) => StatusCode::BAD_REQUEST,
            Error::LabelTaken
            | Error::TooManyLabels
            | Error::NotALabel
            | Error::AccountInbox
            | Error::NotInTrash
            | Error::DomainTaken
            | Error::AddressTaken(_)
            | Error::AliasTaken(_)
            | Error::TooManyAliases
            | Error::TooManyRules
            | Error::RulesChanged
            | Error::NotConfirmed(_)
            | Error::TooManyTries
            | Error::TooManyForwards
            | Error::DraftInTrash
            | Error::Waiting
            | Error::NotDue => StatusCode::CONFLICT,
            Error::SendAt => StatusCode::UNPROCESSABLE_ENTITY,
            Error::AskedRecently(_) => StatusCode::TOO_MANY_REQUESTS,
            Error::DraftChanged => StatusCode::PRECONDITION_FAILED,
            Error::TooLarge | Error::FilesTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Error::Storage(err) => return err.into(),
            Error::Database(_) | Error::Index(_) => {
                tracing::error!("mail error: {err}");
                return Self::server_problem();
            }
        };
        Self::new(status, err.to_string())
    }
}

fn bad_request(message: &str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, message)
}

// Mailboxes and labels.

#[derive(Serialize)]
struct MailboxesView {
    /// Inbox and the rest, then labels by name.
    mailboxes: Vec<MailboxView>,
    /// How many days messages stay in Trash and Spam.
    trash_days: u32,
    tabs: TabsView,
    /// How many messages wait until a time their writer chose.
    scheduled: u64,
}

/// The Inbox's tabs.
#[derive(Serialize)]
struct TabsView {
    /// The ones shown besides Primary, in order. None: tabs are off.
    shown: Vec<Tab>,
    /// How many conversations in each have unread mail.
    unread: BTreeMap<Tab, u64>,
}

#[derive(Serialize)]
struct MailboxView {
    id: MailboxId,
    /// Null for a label.
    role: Option<&'static str>,
    name: String,
    /// Unread conversations, or for Drafts, how many there are.
    count: u64,
    /// For an account's Inbox, its address.
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<String>,
}

/// `GET /mailboxes`: what the sidebar shows.
async fn mailboxes(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<MailboxesView>, ApiError> {
    let owner = me.user.id;
    let counted = state.store.counted(owner).await?;
    let accounts: BTreeMap<MailboxId, String> = state
        .store
        .linked(owner)
        .await?
        .into_iter()
        .map(|account| (account.inbox, account.address))
        .collect();
    let (shown, unread, scheduled) = state
        .store
        .db
        .read(move |conn| {
            Ok::<_, Error>((
                crate::tabs::shown(conn, owner)?,
                crate::tabs::unread(conn, owner)?,
                crate::later::scheduled_count(conn, owner)?,
            ))
        })
        .await?;
    let mailboxes = counted
        .into_iter()
        .map(|mailbox| MailboxView {
            id: mailbox.id,
            role: mailbox.role.map(Role::as_str),
            name: mailbox.name,
            // With tabs, the Inbox counts Primary's, as Gmail's does.
            count: match mailbox.role {
                Some(Role::Inbox) if !shown.is_empty() => {
                    unread.get(&Tab::Primary).copied().unwrap_or(0)
                }
                _ => mailbox.count,
            },
            account: accounts.get(&mailbox.id).cloned(),
        })
        .collect();
    Ok(Json(MailboxesView {
        mailboxes,
        trash_days: state.storage.retention().await?.trash_days,
        tabs: TabsView { shown, unread },
        scheduled,
    }))
}

#[derive(Deserialize)]
struct LabelName {
    /// With the labels it's nested in, such as `House/Bills`.
    name: String,
}

#[derive(Serialize)]
struct LabelView {
    id: MailboxId,
}

/// `POST /labels`: makes a label.
async fn make_label(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(label): Json<LabelName>,
) -> Result<(StatusCode, Json<LabelView>), ApiError> {
    let id = state.store.make_label(me.user.id, &label.name).await?;
    Ok((StatusCode::CREATED, Json(LabelView { id })))
}

/// `PATCH /labels/{id}`: renames a label, or moves it into another, with
/// the ones in it.
async fn rename_label(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MailboxId>,
    Json(label): Json<LabelName>,
) -> Result<StatusCode, ApiError> {
    state
        .store
        .rename_label(me.user.id, id, &label.name)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /labels/{id}`: deletes a label and the ones in it. Their
/// messages stay.
async fn delete_label(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MailboxId>,
) -> Result<StatusCode, ApiError> {
    state.store.delete_label(me.user.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The list called `name`, with the rest of the person's mailboxes, for
/// telling which messages are their own.
struct List {
    view: View,
    sent: MailboxId,
    drafts: MailboxId,
    inbox: MailboxId,
    spam: MailboxId,
    /// Inbox and the rest, and accounts' Inboxes, which aren't shown as
    /// labels.
    roles: BTreeSet<MailboxId>,
    /// The Inbox and accounts' Inboxes.
    inboxes: BTreeSet<MailboxId>,
}

async fn list(state: &MailState, owner: UserId, name: &str) -> Result<List, ApiError> {
    let roles = state.store.roles(owner).await?;
    let theirs = state
        .store
        .db
        .read(move |conn| crate::linked::inboxes(conn, owner))
        .await?;
    let with = |role: Role| {
        roles
            .get(&role)
            .copied()
            .ok_or_else(ApiError::server_problem)
    };
    let view = match (name, Role::parse(name)) {
        ("starred", _) => View::Starred,
        ("all", _) => View::All,
        ("scheduled", _) => View::Scheduled,
        (_, Some(role)) => View::Mailbox(with(role)?),
        (id, None) => View::Mailbox(id.parse().map_err(|_| Error::NoMailbox)?),
    };
    Ok(List {
        view,
        sent: with(Role::Sent)?,
        drafts: with(Role::Drafts)?,
        inbox: with(Role::Inbox)?,
        spam: with(Role::Spam)?,
        inboxes: &theirs | &BTreeSet::from([with(Role::Inbox)?]),
        roles: &roles.into_values().collect::<BTreeSet<_>>() | &theirs,
    })
}

impl List {
    /// Whether the person wrote it themselves.
    fn is_own(&self, message: &Message) -> bool {
        message.mailboxes.contains(&self.sent) || message.mailboxes.contains(&self.drafts)
    }

    /// Whether any of `messages` is in an Inbox, the person's own or an
    /// account's.
    fn in_inbox(&self, messages: &[Message]) -> bool {
        messages
            .iter()
            .any(|message| !message.mailboxes.is_disjoint(&self.inboxes))
    }

    /// The labels on any of `messages`.
    fn labels<'a>(&self, messages: impl IntoIterator<Item = &'a Message>) -> Vec<MailboxId> {
        let labels: BTreeSet<MailboxId> = messages
            .into_iter()
            .flat_map(|message| &message.mailboxes)
            .filter(|id| !self.roles.contains(id))
            .copied()
            .collect();
        labels.into_iter().collect()
    }
}

// Conversations.

#[derive(Deserialize)]
struct ListQuery {
    #[serde(rename = "in")]
    list: String,
    /// The `next` of the page before.
    after: Option<String>,
    /// Words to find.
    #[serde(default)]
    q: String,
    /// An address, or words in someone's name or address.
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    /// Times as `2026-12-14T00:00:00.000Z`: from the first, and before the
    /// second.
    since: Option<String>,
    until: Option<String>,
    #[serde(default)]
    unread: bool,
    #[serde(default)]
    starred: bool,
    /// Only with files attached.
    #[serde(default)]
    files: bool,
    /// For the Inbox, the tab to list, while there are tabs.
    tab: Option<String>,
    /// Each message on its own row, rather than conversations. A search,
    /// or a list narrowed by its filters, lists conversations still.
    #[serde(default)]
    single: bool,
}

impl ListQuery {
    async fn wanted(&self, addresses: &Addresses) -> Result<Wanted, ApiError> {
        let directory = addresses.directory().await?;
        let who = |typed: &str| {
            let typed = typed.trim();
            let words = Words::parse(typed);
            match typed.to_lowercase().rsplit_once('@') {
                Some((name, host)) if !name.is_empty() && !host.is_empty() => {
                    // Someone on this server is the same person at every
                    // address they've had.
                    let all = directory.same_person(typed).unwrap_or_default();
                    Some(Who::At(
                        all.into_iter().chain([typed.to_lowercase()]).collect(),
                    ))
                }
                _ if words.is_empty() => None,
                _ => Some(Who::Named(words)),
            }
        };
        for time in self.since.iter().chain(&self.until) {
            let shape = "0000-00-00T00:00:00.000Z";
            let fits = time.len() == shape.len()
                && time.chars().zip(shape.chars()).all(|(c, like)| match like {
                    '0' => c.is_ascii_digit(),
                    like => c == like,
                });
            if !fits {
                return Err(bad_request("That isn't a time Mail can read."));
            }
        }
        Ok(Wanted {
            words: Words::parse(&self.q),
            from: who(&self.from),
            to: who(&self.to),
            unread: self.unread,
            starred: self.starred,
            files: self.files,
            since: self.since.clone(),
            until: self.until.clone(),
        })
    }
}

#[derive(Serialize)]
struct ConversationsView {
    conversations: Vec<ConversationView>,
    /// Whether each row is one message, whose ID is the row's.
    single: bool,
    /// Where the next page starts, if there is one.
    next: Option<String>,
}

/// A conversation, as a row in a list.
#[derive(Serialize)]
struct ConversationView {
    /// The conversation's, or with each message on its own, the message's.
    id: Uuid,
    /// With each message on its own, its conversation.
    #[serde(skip_serializing_if = "Option::is_none")]
    thread: Option<ThreadId>,
    subject: String,
    /// Who wrote in it, in the order they first did.
    people: Vec<Writer>,
    /// In Sent and Drafts, who the newest message there is to.
    to: Vec<String>,
    /// How many messages it has.
    messages: usize,
    /// The start of the newest message.
    preview: String,
    at: String,
    unread: bool,
    starred: bool,
    attachments: bool,
    /// Whether it has a draft.
    draft: bool,
    /// The draft, when that's all there is to it, unless it's waiting to be
    /// sent.
    draft_id: Option<MessageId>,
    /// When its soonest message waiting to be sent goes.
    #[serde(skip_serializing_if = "Option::is_none")]
    scheduled: Option<String>,
    /// While it's snoozed, when it comes back.
    #[serde(skip_serializing_if = "Option::is_none")]
    snoozed: Option<String>,
    labels: Vec<MailboxId>,
    /// Whether any of it is in Inbox, which a search shows.
    inbox: bool,
    /// What a search found in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    found: Option<FoundView>,
}

#[derive(Serialize)]
struct FoundView {
    /// The newest message that has everything asked for.
    message: MessageId,
    /// Its text around the words, unless they're in the subject or
    /// someone's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<Vec<PieceView>>,
}

#[derive(Serialize)]
struct PieceView {
    text: String,
    matched: bool,
}

/// Someone who wrote in a conversation.
#[derive(Serialize)]
struct Writer {
    name: String,
    address: String,
    /// Whether it's the reader themselves.
    me: bool,
    unread: bool,
}

fn read(message: &Message) -> Option<&Read> {
    match &message.reading {
        Reading::Done(read) => Some(read),
        Reading::Waiting | Reading::Failed => None,
    }
}

impl ConversationView {
    fn new(list: &List, conversation: Conversation, extra: &Extra) -> Self {
        let waiting = &extra.waiting;
        let messages = &conversation.messages;
        let scheduled = messages
            .iter()
            .filter_map(|message| waiting.get(&message.id))
            .min()
            .cloned();
        let mut people: Vec<Writer> = Vec::new();
        for message in messages {
            let me = list.is_own(message);
            let unread = !message.flags.contains(&Flag::Seen);
            let from = read(message).and_then(|read| read.from.first());
            let address = from.map(|from| from.address.clone()).unwrap_or_default();
            match people
                .iter_mut()
                .find(|known| (known.me && me) || (!me && !known.me && known.address == address))
            {
                Some(known) => known.unread |= unread,
                None => people.push(Writer {
                    name: from
                        .and_then(|from| from.name.clone())
                        .unwrap_or_else(|| address.clone()),
                    address,
                    me,
                    unread,
                }),
            }
        }
        // Among everything, what nobody has answered yet shows who it's to
        // as well.
        let alone = list.view == View::All && messages.iter().all(|one| list.is_own(one));
        let to = messages
            .iter()
            .rfind(|message| match list.view {
                View::Mailbox(id) if id == list.sent || id == list.drafts => {
                    message.mailboxes.contains(&id)
                }
                View::Scheduled => waiting.contains_key(&message.id),
                _ => alone,
            })
            .and_then(read)
            .map(|read| {
                let to = [&read.to, &read.cc, &read.bcc];
                to.into_iter()
                    .flatten()
                    .take(MAX_TO)
                    .map(|to| to.name.clone().unwrap_or_else(|| to.address.clone()))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            id: conversation.id.as_uuid(),
            thread: None,
            to,
            subject: messages
                .iter()
                .find_map(read)
                .map(|read| read.subject.clone())
                .unwrap_or_default(),
            people,
            messages: messages.len(),
            preview: messages
                .last()
                .and_then(read)
                .map(|read| read.preview.clone())
                .unwrap_or_default(),
            at: conversation.at,
            unread: messages
                .iter()
                .any(|message| !message.flags.contains(&Flag::Seen)),
            starred: messages
                .iter()
                .any(|message| message.flags.contains(&Flag::Starred)),
            attachments: messages
                .iter()
                .filter_map(read)
                .any(|read| read.attachments.iter().any(|file| !file.shown)),
            draft: messages
                .iter()
                .any(|message| message.mailboxes.contains(&list.drafts)),
            draft_id: match &messages[..] {
                [only]
                    if only.mailboxes.contains(&list.drafts) && !waiting.contains_key(&only.id) =>
                {
                    Some(only.id)
                }
                _ => None,
            },
            scheduled,
            snoozed: extra.snoozed.get(&conversation.id).cloned(),
            labels: list.labels(messages),
            inbox: list.in_inbox(messages),
            found: None,
        }
    }

    fn found(list: &List, found: Found, extra: &Extra) -> Self {
        Self {
            found: Some(FoundView {
                message: found.message,
                line: found.line.map(|line| {
                    line.into_iter()
                        .map(|piece| PieceView {
                            text: piece.text,
                            matched: piece.matched,
                        })
                        .collect()
                }),
            }),
            ..Self::new(list, found.conversation, extra)
        }
    }
}

/// `GET /conversations?in=…`: a page of a list, newest first. The rest of
/// the query narrows it to conversations with a message that has all of it.
async fn conversations(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Query(query): Query<ListQuery>,
) -> Result<Json<ConversationsView>, ApiError> {
    let list = list(&state, me.user.id, &query.list).await?;
    let wanted = query.wanted(&state.addresses).await?;
    let after = query
        .after
        .map(|after| {
            let (at, id) = after.split_once('_')?;
            Some(Place(at.to_owned(), id.parse().ok()?))
        })
        .map(|place| place.ok_or_else(|| bad_request("That isn't a place in a list.")))
        .transpose()?;
    let tab = match &query.tab {
        Some(name) if list.view == View::Mailbox(list.inbox) => {
            Some(Tab::parse(name).ok_or_else(|| bad_request("Mail doesn't have that tab."))?)
        }
        _ => None,
    };
    let single = query.single && wanted.is_empty();
    let (conversations, next) = if wanted.is_empty() {
        let (found, next) = state
            .store
            .conversations(me.user.id, list.view, tab, after, PAGE, single)
            .await?;
        let extra = Extra::of(
            &state,
            me.user.id,
            found.iter().map(|one| (one.id, &one.messages)),
        )
        .await?;
        let rows = found.into_iter();
        (
            rows.map(|one| {
                let message = one.messages.first().map(|message| message.id);
                let thread = one.id;
                let mut row = ConversationView::new(&list, one, &extra);
                if let (true, Some(message)) = (single, message) {
                    row.id = message.as_uuid();
                    row.thread = Some(thread);
                }
                row
            })
            .collect(),
            next,
        )
    } else {
        let (found, next) = state
            .store
            .find(me.user.id, list.view, wanted, after, PAGE)
            .await?;
        let extra = Extra::of(
            &state,
            me.user.id,
            found
                .iter()
                .map(|one| (one.conversation.id, &one.conversation.messages)),
        )
        .await?;
        let rows = found.into_iter();
        (
            rows.map(|one| ConversationView::found(&list, one, &extra))
                .collect(),
            next,
        )
    };
    Ok(Json(ConversationsView {
        conversations,
        single,
        next: next.map(|Place(at, id)| format!("{at}_{id}")),
    }))
}

/// What list rows show besides their messages.
struct Extra {
    /// When each draft waiting until a time its writer chose goes.
    waiting: HashMap<MessageId, String>,
    /// When each snoozed conversation comes back.
    snoozed: HashMap<ThreadId, String>,
}

impl Extra {
    async fn of<'a>(
        state: &MailState,
        owner: UserId,
        conversations: impl Iterator<Item = (ThreadId, &'a Vec<Message>)> + Clone,
    ) -> Result<Self, ApiError> {
        let threads = conversations.clone().map(|(id, _)| id).collect();
        Ok(Self {
            waiting: scheduled_in(state, conversations.map(|(_, messages)| messages)).await?,
            snoozed: crate::snooze::until_of(&state.store.db, owner, threads).await?,
        })
    }
}

/// When each draft in these conversations goes, of those waiting until a
/// time their writer chose.
async fn scheduled_in<'a>(
    state: &MailState,
    conversations: impl Iterator<Item = &'a Vec<Message>>,
) -> Result<HashMap<MessageId, String>, ApiError> {
    let drafts: Vec<MessageId> = conversations
        .flatten()
        .filter(|message| message.flags.contains(&Flag::Draft))
        .map(|message| message.id)
        .collect();
    if drafts.is_empty() {
        return Ok(HashMap::new());
    }
    Ok(crate::later::scheduled(&state.store.db, drafts).await?)
}

#[derive(Deserialize)]
struct OpenQuery {
    #[serde(rename = "in")]
    list: String,
    /// Whether the ID is a message's, to open on its own.
    #[serde(default)]
    single: bool,
}

#[derive(Serialize)]
struct OpenView {
    id: ThreadId,
    subject: String,
    labels: Vec<MailboxId>,
    /// Whether any of it is in Inbox.
    inbox: bool,
    /// While it's snoozed, when it comes back.
    #[serde(skip_serializing_if = "Option::is_none")]
    snoozed: Option<String>,
    /// Oldest first.
    messages: Vec<MessageView>,
}

/// A message in an open conversation. Its text is at `/messages/{id}/page`.
#[derive(Serialize)]
struct MessageView {
    id: MessageId,
    /// "done", "waiting" for one that arrived a moment ago, or "failed" for
    /// one that can't be read, which can still be downloaded.
    reading: &'static str,
    /// Null when the message doesn't say.
    from: Option<Person>,
    to: Vec<Person>,
    cc: Vec<Person>,
    bcc: Vec<Person>,
    reply_to: Vec<Person>,
    /// When the sender says they sent it, in seconds since 1970.
    sent_at: Option<i64>,
    received_at: String,
    size: u64,
    preview: String,
    attachments: Vec<Attachment>,
    /// Whether the reader wrote it.
    me: bool,
    unread: bool,
    starred: bool,
    draft: bool,
    /// Who it hasn't reached yet, of the people it was sent to.
    undelivered: Vec<UndeliveredView>,
    /// Whether it came from another server that failed the checks of
    /// where mail comes from, so it may not be from who it says.
    failed_checks: bool,
    /// Whether the spam filter put it in Spam, while it's there.
    filtered: bool,
    /// Whether its pictures from the internet show without asking, since
    /// the reader always sees them from its sender.
    pictures: bool,
    /// The version of how it's shown, for the page's address.
    version: u32,
    /// The address of the account elsewhere it came through, which an
    /// answer goes from.
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<String>,
    /// Another of the reader's addresses here that it came to, such as an
    /// alias, which an answer goes from.
    #[serde(skip_serializing_if = "Option::is_none")]
    answer_from: Option<String>,
    /// For a draft waiting until a time its writer chose, when it goes.
    #[serde(skip_serializing_if = "Option::is_none")]
    send_at: Option<String>,
}

/// What's known of the messages in a conversation, apart from the messages
/// themselves.
struct Marks {
    failing: std::collections::HashSet<MessageId>,
    filtered: std::collections::HashSet<MessageId>,
    /// Senders the reader always sees pictures from, of the ones here.
    pictures_from: std::collections::HashSet<String>,
    /// The address of the account elsewhere each came through, if any.
    accounts: std::collections::HashMap<MessageId, String>,
    /// The reader's other address here each came to, if any.
    answer_from: HashMap<MessageId, String>,
    /// When each draft waiting until a time its writer chose goes.
    scheduled: HashMap<MessageId, String>,
}

/// Someone a sent message hasn't reached.
#[derive(Serialize)]
struct UndeliveredView {
    #[serde(flatten)]
    to: Person,
    /// Why: "full" when their storage here is, "unreachable" when their
    /// mail server is, "said" with what it answered, or "problem".
    why: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    said: Option<String>,
    /// When Accordion stops trying.
    until: String,
}

impl From<&Undelivered> for UndeliveredView {
    fn from(one: &Undelivered) -> Self {
        let (why, said) = match &one.waits {
            Waits::Full => ("full", None),
            Waits::Problem => ("problem", None),
            Waits::Unreachable => ("unreachable", None),
            Waits::Said(said) => ("said", Some(said.clone())),
            Waits::Insecure => ("insecure", None),
            Waits::Relay => ("relay", None),
        };
        Self {
            to: one.to.clone(),
            why,
            said,
            until: one.until.clone(),
        }
    }
}

impl MessageView {
    fn new(list: &List, message: Message, undelivered: &[Undelivered], marks: &Marks) -> Self {
        let me = list.is_own(&message);
        let draft = message.mailboxes.contains(&list.drafts);
        let (reading, read) = match message.reading {
            Reading::Waiting => ("waiting", Read::default()),
            Reading::Done(read) => ("done", *read),
            Reading::Failed => ("failed", Read::default()),
        };
        let failed_checks = marks.failing.contains(&message.id);
        let from = read.from.into_iter().next();
        // Someone pretending to be a sender doesn't get their pictures
        // shown, and nothing in Spam shows them without asking.
        let pictures = !failed_checks
            && !message.mailboxes.contains(&list.spam)
            && from
                .as_ref()
                .is_some_and(|from| marks.pictures_from.contains(&from.address.to_lowercase()));
        Self {
            id: message.id,
            reading,
            from,
            to: read.to,
            cc: read.cc,
            bcc: read.bcc,
            reply_to: read.reply_to,
            sent_at: read.sent_at,
            received_at: message.received_at,
            size: message.size,
            preview: read.preview,
            attachments: read
                .attachments
                .into_iter()
                .filter(|file| !file.shown)
                .collect(),
            me,
            unread: !message.flags.contains(&Flag::Seen),
            starred: message.flags.contains(&Flag::Starred),
            draft,
            undelivered: undelivered
                .iter()
                .filter(|one| one.message == message.id)
                .map(UndeliveredView::from)
                .collect(),
            failed_checks,
            // Once out of Spam, it's the person's word that counts.
            filtered: marks.filtered.contains(&message.id)
                && message.mailboxes.contains(&list.spam),
            pictures,
            version: show::VERSION,
            account: marks.accounts.get(&message.id).cloned(),
            answer_from: marks.answer_from.get(&message.id).cloned(),
            send_at: marks.scheduled.get(&message.id).cloned(),
        }
    }
}

/// `GET /conversations/{id}?in=…`: an open conversation, with the messages
/// that list shows. Opening one doesn't mark it as read: the web app does,
/// with `POST /changes`.
async fn conversation(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<Uuid>,
    Query(query): Query<OpenQuery>,
) -> Result<Json<OpenView>, ApiError> {
    let list = list(&state, me.user.id, &query.list).await?;
    let (id, messages) = match query.single {
        false => {
            let id = ThreadId::from_uuid(id);
            (
                id,
                state.store.conversation(me.user.id, id, list.view).await?,
            )
        }
        true => {
            let one = MessageId::from_uuid(id);
            let thread = state.store.message(me.user.id, one).await?.thread;
            let mut messages = state
                .store
                .conversation(me.user.id, thread, list.view)
                .await?;
            messages.retain(|message| message.id == one);
            if messages.is_empty() {
                return Err(Error::NotFound.into());
            }
            (thread, messages)
        }
    };
    let undelivered = state.store.undelivered(me.user.id, id).await?;
    let ids: Vec<MessageId> = messages.iter().map(|message| message.id).collect();
    let senders = crate::pictures::senders(&state.store.db, me.user.id).await?;
    let scheduled = scheduled_in(&state, std::iter::once(&messages)).await?;
    let snoozed = crate::snooze::until_of(&state.store.db, me.user.id, vec![id])
        .await?
        .remove(&id);
    let directory = state.addresses.directory().await?;
    let own = directory.of(&me.user).address;
    let answer_from = messages
        .iter()
        .filter_map(|message| {
            let read = read(message)?;
            let to = read.to.iter().chain(&read.cc);
            let address = to
                .filter_map(|person| directory.sends_from(me.user.id, &person.address))
                .find(|address| *address != own)?;
            Some((message.id, address))
        })
        .collect();
    let marks = Marks {
        answer_from,
        scheduled,
        failing: crate::incoming::failing(&state.store.db, ids.clone()).await?,
        filtered: crate::spam::filtered(&state.store.db, ids.clone()).await?,
        pictures_from: senders.into_iter().collect(),
        accounts: crate::linked::came_through(&state.store.db, ids).await?,
    };
    Ok(Json(OpenView {
        id,
        subject: messages
            .iter()
            .find_map(read)
            .map(|read| read.subject.clone())
            .unwrap_or_default(),
        labels: list.labels(&messages),
        inbox: list.in_inbox(&messages),
        snoozed,
        messages: messages
            .into_iter()
            .map(|message| MessageView::new(&list, message, &undelivered, &marks))
            .collect(),
    }))
}

// Changes.

#[derive(Deserialize)]
struct ChangeRequest {
    /// The list they were chosen in.
    #[serde(rename = "in")]
    list: String,
    #[serde(default)]
    conversations: Vec<ThreadId>,
    /// Single messages, instead of whole conversations.
    #[serde(default)]
    messages: Vec<MessageId>,
    /// "read", "unread", "star", "unstar", "archive", "inbox", "trash",
    /// "spam", "restore", "label", "unlabel", "move", "tab", "snooze", or
    /// "delete", which deletes messages in Trash or Spam for good.
    change: String,
    /// For "label", "unlabel", and "move".
    label: Option<MailboxId>,
    /// For "tab": the inbox tab to move them to.
    tab: Option<String>,
    /// For "snooze", conversations only: when they come back, as
    /// `2026-12-14T08:00:00.000Z`.
    until: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Undoable {
    /// How each message that changed was. Deleting for good has none.
    was: Vec<Was>,
}

/// `POST /changes`: changes conversations or messages, and says how they
/// were, for `POST /changes/undo`.
async fn change(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(request): Json<ChangeRequest>,
) -> Result<Json<Undoable>, ApiError> {
    if request.conversations.len() + request.messages.len() > MAX_CHANGED {
        return Err(bad_request(
            "That's too many messages at once. Choose fewer.",
        ));
    }
    let chosen = match (request.conversations, request.messages) {
        (conversations, messages) if messages.is_empty() => Chosen::Conversations(conversations),
        (conversations, messages) if conversations.is_empty() => Chosen::Messages(messages),
        _ => return Err(bad_request("Choose conversations or messages, not both.")),
    };
    let list = list(&state, me.user.id, &request.list).await?;
    let label = || request.label.ok_or_else(|| bad_request("Choose a label."));
    let change = match request.change.as_str() {
        "read" => Change::Read,
        "unread" => Change::Unread,
        "star" => Change::Star,
        "unstar" => Change::Unstar,
        "archive" => Change::Archive,
        "inbox" => Change::Inbox,
        "trash" => Change::Trash,
        "spam" => Change::Spam,
        "restore" => Change::Restore,
        "label" => Change::Label(label()?),
        "unlabel" => Change::Unlabel(label()?),
        "move" => Change::Move(label()?),
        "tab" => Change::Tab(
            request
                .tab
                .as_deref()
                .and_then(Tab::parse)
                .ok_or_else(|| bad_request("Choose a tab."))?,
        ),
        "delete" => {
            state
                .store
                .delete_chosen(me.user.id, list.view, chosen)
                .await?;
            return Ok(Json(Undoable { was: Vec::new() }));
        }
        "snooze" => {
            if matches!(chosen, Chosen::Messages(_)) {
                return Err(bad_request("Choose conversations to snooze."));
            }
            let until = request
                .until
                .ok_or_else(|| bad_request("Choose when it comes back."))?;
            let was = state
                .store
                .snooze(me.user.id, list.view, chosen, until)
                .await?;
            return Ok(Json(Undoable { was }));
        }
        _ => return Err(bad_request("Mail doesn't know that change.")),
    };
    let was = state
        .store
        .change(me.user.id, list.view, chosen, change)
        .await?;
    // What the person says is spam or not teaches their filter.
    let learned = match change {
        Change::Spam => Some((true, was.iter().map(|one| one.id).collect())),
        Change::Restore | Change::Inbox | Change::Move(_) => Some((
            false,
            was.iter()
                .filter(|one| one.mailboxes.contains(&list.spam))
                .map(|one| one.id)
                .collect(),
        )),
        _ => None,
    };
    if let Some((spam, ids)) = learned
        && let Err(err) = crate::spam::learn(&state.store.db, me.user.id, ids, spam).await
    {
        tracing::warn!(%err, "couldn't teach the spam filter");
    }
    // And moving them between tabs teaches the sorter.
    if let Change::Tab(tab) = change
        && let Err(err) = crate::tabs::learn(
            &state.store.db,
            me.user.id,
            was.iter().map(|one| one.id).collect(),
            tab,
        )
        .await
    {
        tracing::warn!(%err, "couldn't teach the inbox's sorter");
    }
    Ok(Json(Undoable { was }))
}

/// `POST /changes/undo`: puts messages back as a change's answer says they
/// were.
async fn undo(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(undo): Json<Undoable>,
) -> Result<StatusCode, ApiError> {
    let ids: Vec<MessageId> = undo.was.iter().map(|one| one.id).collect();
    state.store.undo(me.user.id, undo.was).await?;
    // A mark taken back is forgotten.
    if let Err(err) = crate::spam::settle(&state.store.db, me.user.id, ids.clone()).await {
        tracing::warn!(%err, "couldn't teach the spam filter");
    }
    if let Err(err) = crate::tabs::settle(&state.store.db, me.user.id, ids).await {
        tracing::warn!(%err, "couldn't teach the inbox's sorter");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /trash`: deletes everything in Trash for good.
async fn empty_trash(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<StatusCode, ApiError> {
    state.store.empty(me.user.id, Role::Trash).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /spam`: deletes everything in Spam for good.
async fn empty_spam(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<StatusCode, ApiError> {
    state.store.empty(me.user.id, Role::Spam).await?;
    Ok(StatusCode::NO_CONTENT)
}

// What a message holds.

/// Headers for anything out of a message: only the reader's browser keeps
/// it, and asks again each time, so nothing shows after signing out.
/// Returns them with the answer to send, if the browser has it already.
fn headers(message: &Message, kind: &str, request: &HeaderMap) -> (HeaderMap, Option<Response>) {
    let tag = HeaderValue::try_from(format!("\"{}-{kind}\"", message.hash.to_hex()))
        .expect("hex and a short name are a valid header");
    let known = request.get(IF_NONE_MATCH) == Some(&tag);
    let mut headers = HeaderMap::new();
    headers.insert(ETAG, tag);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    // Browsers don't look up the names of sites it links to until they're
    // opened.
    headers.insert("x-dns-prefetch-control", HeaderValue::from_static("off"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox"));
    let answer = known.then(|| (StatusCode::NOT_MODIFIED, headers.clone()).into_response());
    (headers, answer)
}

impl MailState {
    /// Runs one of Mail's commands on a message, in the sandbox.
    async fn run(&self, message: &Message, args: &[&str]) -> Result<Vec<u8>, ApiError> {
        let _turn = self.reads.acquire().await.expect("it's never closed");
        let contents = self.store.contents(message.hash).await?;
        self.thumbnails
            .run_command(args, &contents)
            .await
            .map_err(|why| {
                tracing::warn!(%why, message = %message.id, "couldn't open a message");
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "This message can't be shown. You can still download it.",
                )
            })
    }
}

impl MailState {
    /// One of a message's files, decoded. A draft's are kept beside it.
    async fn part(&self, message: &Message, owner: UserId, part: u32) -> Result<Vec<u8>, ApiError> {
        match self.store.draft_file(owner, message.id, part).await? {
            Some(file) => Ok(self.store.contents(file.hash).await?),
            None => self.run(message, &[PART_COMMAND, &part.to_string()]).await,
        }
    }
}

/// Nothing runs, nothing comes from anywhere but this server, and only
/// Accordion's own pages can frame it. Without `allow-scripts`, sharing the
/// server's origin only lets the web app measure the page and style it.
const PAGE_POLICY: &str = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; \
     frame-ancestors 'self'; base-uri 'none'; form-action 'none'; \
     sandbox allow-same-origin allow-popups allow-popups-to-escape-sandbox";

/// How a message's page looks before its own styles. The web app sets the
/// colors to match its own, for messages that have none.
const PAGE_STYLE: &str = "\
html{color-scheme:light;overflow-wrap:anywhere;-webkit-text-size-adjust:100%}\
html.plain{color:var(--text,#1c2430);color-scheme:var(--scheme,light)}\
html.styled{color:#1c2430;background:#fff}\
body{margin:0;font:15px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}\
a{color:var(--accent,#1a5fb4)}:where(html.styled) a{color:#1a5fb4}\
img{max-width:100%}img:not([height]){height:auto}\
pre{white-space:pre-wrap}\
html.plain body{max-width:50em}\
.plain-text{white-space:pre-wrap}\
blockquote{margin:0 0 0 2px;padding-left:12px;border-left:2px solid color-mix(in srgb,currentColor 25%,transparent)}\
.left-out{opacity:.7}\
details>summary{display:block;width:max-content;margin:8px 0;padding:0 8px;line-height:16px;\
border-radius:8px;background:color-mix(in srgb,currentColor 12%,transparent);cursor:pointer}\
details>summary::-webkit-details-marker{display:none}";

#[derive(Deserialize)]
struct PageQuery {
    /// Shows pictures from the internet, through the server.
    pictures: Option<String>,
}

/// `GET /messages/{id}/page`: a message's text as a page, for a frame in
/// the web app. `?v=` is the message's `version`, and `?pictures=1` shows
/// its pictures from the internet.
async fn page(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MessageId>,
    Query(query): Query<PageQuery>,
    request: HeaderMap,
) -> Result<Response, ApiError> {
    let message = state.store.message(me.user.id, id).await?;
    let with_pictures = query.pictures.is_some();
    let kind = format!(
        "page{}{}",
        show::VERSION,
        if with_pictures { "p" } else { "" }
    );
    let (mut headers, known) = headers(&message, &kind, &request);
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(PAGE_POLICY),
    );
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if known.is_some() {
        return Ok((StatusCode::NOT_MODIFIED, headers).into_response());
    }
    let Shown {
        html,
        styled,
        blocked,
        remote,
    } = state.shown(&message, with_pictures).await?;
    if with_pictures {
        state.pictures.keep_list(message.hash, remote);
    }
    let class = if styled { "styled" } else { "plain" };
    let page = format!(
        "<!DOCTYPE html><html class=\"{class}\" data-blocked=\"{blocked}\"><head>\
         <meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <style>{PAGE_STYLE}</style></head><body>{html}</body></html>"
    );
    Ok((headers, page).into_response())
}

impl MailState {
    /// A message written for a page, by the sandbox.
    async fn shown(&self, message: &Message, with_pictures: bool) -> Result<Shown, ApiError> {
        let args: &[&str] = match with_pictures {
            true => &[show::COMMAND, show::WITH_PICTURES],
            false => &[show::COMMAND],
        };
        let answer = self.run(message, args).await?;
        serde_json::from_slice(&answer).map_err(|err| {
            tracing::warn!(%err, message = %message.id, "the sandbox answered with something else");
            ApiError::server_problem()
        })
    }
}

/// How long a browser keeps a picture from the internet.
const PICTURE_CACHE: &str = "private, max-age=86400";

/// `GET /messages/{id}/pictures/{place}`: one of a message's pictures from
/// the internet, by its place in the message, fetched by the server.
async fn picture(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path((id, place)): Path<(MessageId, usize)>,
) -> Result<Response, ApiError> {
    let message = state.store.message(me.user.id, id).await?;
    let addresses = match state.pictures.list(message.hash) {
        Some(addresses) => addresses,
        None => {
            let shown = state.shown(&message, true).await?;
            state.pictures.keep_list(message.hash, shown.remote)
        }
    };
    let gone = || ApiError::new(StatusCode::NOT_FOUND, "That picture isn't there.");
    let address = addresses.get(place).ok_or_else(gone)?;
    let (kind, body) = match state.pictures.fetch(address).await {
        Ok(found) => found,
        Err(crate::pictures::Missing::Gone) => return Err(gone()),
        Err(crate::pictures::Missing::Failed) => {
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "The picture's server didn't answer.",
            ));
        }
    };
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(kind));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(PICTURE_CACHE));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox"));
    Ok((headers, body.as_ref().clone()).into_response())
}

/// `GET /messages/{id}/original`: the whole message, as it arrived.
async fn original(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MessageId>,
    request: HeaderMap,
) -> Result<Response, ApiError> {
    let message = state.store.message(me.user.id, id).await?;
    let (mut headers, known) = headers(&message, "original", &request);
    if let Some(known) = known {
        return Ok(known);
    }
    let subject = read(&message).map_or("", |read| read.subject.as_str());
    let name = file_name(
        Some(subject)
            .filter(|it| !it.is_empty())
            .unwrap_or("Message"),
    );
    headers.insert(
        CONTENT_DISPOSITION,
        disposition("attachment", &format!("{name}.eml")),
    );
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("message/rfc822"));
    let contents = state.store.contents(message.hash).await?;
    Ok((headers, contents).into_response())
}

/// One of a message's files, by its number.
fn attachment(message: &Message, part: u32) -> Result<Attachment, ApiError> {
    read(message)
        .and_then(|read| read.attachments.iter().find(|file| file.part == part))
        .cloned()
        .ok_or_else(ApiError::not_found)
}

#[derive(Deserialize)]
struct PartQuery {
    /// Set to show a picture rather than download it.
    show: Option<String>,
}

/// `GET /messages/{id}/parts/{part}`: a file in a message, to download, or
/// with `?show=1`, a picture to show.
async fn part(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path((id, part)): Path<(MessageId, u32)>,
    Query(query): Query<PartQuery>,
    request: HeaderMap,
) -> Result<Response, ApiError> {
    let message = state.store.message(me.user.id, id).await?;
    let file = attachment(&message, part)?;
    let picture = query
        .show
        .is_some()
        .then(|| picture_type(&file.content_type))
        .flatten();
    let kind = format!("{part}{}", if picture.is_some() { "s" } else { "" });
    let (mut headers, known) = headers(&message, &kind, &request);
    if let Some(known) = known {
        return Ok(known);
    }
    let contents = state.part(&message, me.user.id, part).await?;
    match picture {
        Some(content_type) => {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        }
        None => {
            // Never shown as a page of this server's, whatever it says it is.
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            headers.insert(
                CONTENT_DISPOSITION,
                disposition("attachment", &name_of(&file)),
            );
        }
    }
    Ok((headers, contents).into_response())
}

#[derive(Serialize)]
struct SavedView {
    /// The file in My Drive.
    id: accordion_types::ItemId,
    name: String,
}

/// `POST /messages/{id}/parts/{part}/save`: keeps a file in a message at
/// the top of My Drive, numbered if its name is taken.
async fn save_part(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path((id, part)): Path<(MessageId, u32)>,
) -> Result<(StatusCode, Json<SavedView>), ApiError> {
    let message = state.store.message(me.user.id, id).await?;
    let file = attachment(&message, part)?;
    let contents = state.part(&message, me.user.id, part).await?;
    let storage = state.storage.acting_as(actor(&me));
    let top = storage.top_folder(me.user.id).await?;
    let wanted = name_of(&file);
    let mut number = 1;
    loop {
        let name = numbered(&wanted, number);
        match storage.create_file(top, &name, &contents[..]).await {
            Ok(item) => {
                let saved = SavedView {
                    id: item.id,
                    name: item.name,
                };
                return Ok((StatusCode::CREATED, Json(saved)));
            }
            Err(storage::Error::NameTaken { .. }) if number < 1000 => number += 1,
            Err(err) => return Err(err.into()),
        }
    }
}

/// What to call a file in a message, which its sender named or didn't.
fn name_of(file: &Attachment) -> String {
    let kind = file.content_type.as_str();
    let name = file_name(file.name.as_deref().unwrap_or_default());
    if !name.is_empty() {
        return name;
    }
    let extension = match kind {
        "message/rfc822" => "eml",
        "text/plain" => "txt",
        "text/html" => "html",
        "text/calendar" => "ics",
        "application/pdf" => "pdf",
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/gif" => "gif",
        "image/webp" => "webp",
        _ => return "Attachment".to_owned(),
    };
    match extension {
        "eml" => "Message.eml".to_owned(),
        extension => format!("Attachment.{extension}"),
    }
}

/// `name` as a file can be called on any computer, up to 200 bytes long.
/// Empty if nothing in it can be.
fn file_name(name: &str) -> String {
    let name: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => ' ',
            // Characters that turn the text around, so `exe.gpj` can't look
            // like `jpg.exe`.
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => ' ',
            c => c,
        })
        .collect();
    let name = name
        .trim()
        .trim_start_matches('.')
        .trim_end_matches(['.', ' ']);
    if name.len() <= MAX_NAME {
        return name.to_owned();
    }
    let (stem, extension) = split_extension(name);
    let mut end = MAX_NAME - extension.len();
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{extension}", stem[..end].trim_end())
}

const MAX_NAME: usize = 200;

/// `name` cut before its extension, if it has a usual one.
fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(at) if at > 0 && name.len() - at <= 12 => name.split_at(at),
        _ => (name, ""),
    }
}

/// `name`, or `name (2)`, and so on, before its extension.
fn numbered(name: &str, number: u32) -> String {
    match number {
        1 => name.to_owned(),
        _ => {
            let (stem, extension) = split_extension(name);
            format!("{stem} ({number}){extension}")
        }
    }
}

/// A `Content-Disposition` for a file called `name`, in any language.
fn disposition(kind: &str, name: &str) -> HeaderValue {
    let plain: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let encoded: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    HeaderValue::try_from(format!(
        "{kind}; filename=\"{plain}\"; filename*=UTF-8''{encoded}"
    ))
    .expect("the name is ASCII once encoded")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_files_so_any_computer_takes_them() {
        for (given, name) in [
            ("map.png", "map.png"),
            ("../../etc/passwd", "_.._etc_passwd"),
            ("C:\\a\\b.txt", "C__a_b.txt"),
            (" a\nb. ", "a b"),
            ("gpj\u{202e}.exe", "gpj .exe"),
            ("...", ""),
        ] {
            assert_eq!(file_name(given), name, "{given:?}");
        }
        let long = file_name(&format!("{}.docx", "é".repeat(300)));
        assert!(long.len() <= MAX_NAME && long.ends_with("é.docx"), "{long}");
        assert_eq!(numbered("map.png", 2), "map (2).png");
        assert_eq!(numbered("README", 3), "README (3)");
    }
}
