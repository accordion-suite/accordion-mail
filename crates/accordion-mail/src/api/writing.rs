//! Writing messages: who they can go to, drafts and their files, and
//! sending.

use std::collections::BTreeSet;

use accordion_core::identity::User;
use accordion_module::auth::actor;
use accordion_module::{ApiError, Authenticated};
use accordion_types::{ItemId, MessageId, ThreadId, UserId};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

use super::{MailState, attachment, bad_request, file_name, name_of, read};
use crate::addresses::{Destination, Directory};
use crate::compose::{File, Letter, content_type, escaped, quoted};
use crate::drafts::{Answers, Draft, DraftFile, How, MAX_FILES_SIZE, NewFile, Outgoing, Saved};
use crate::later::{self, Writing};
use crate::message::{COMMAND, MAX_MESSAGE, Person, Read};
use crate::show::{FORWARD, QUOTE_COMMAND, Quoted, picture_type};
use crate::store::{Error, Message, Role};

/// The largest draft, as JSON: its text twice, as a page and on its own.
const MAX_DRAFT: usize = 10 * 1024 * 1024;

pub(super) fn routes() -> Router<MailState> {
    let files = usize::try_from(MAX_FILES_SIZE).unwrap_or(usize::MAX);
    Router::new()
        .route("/people", get(people))
        .route("/drafts", post(new_draft))
        .route(
            "/drafts/{id}",
            get(draft).put(save_draft).delete(drop_draft),
        )
        .layer(DefaultBodyLimit::max(MAX_DRAFT))
        .route(
            "/drafts/{id}/files",
            // One byte more, so a file that's too large gets Mail's answer.
            post(add_file).layer(DefaultBodyLimit::max(files + 1)),
        )
        .route("/drafts/{id}/files/drive", post(add_from_drive))
        .route("/drafts/{id}/files/{number}", delete(remove_file))
        .route("/drafts/{id}/send", post(send))
        .route("/drafts/{id}/cancel", post(cancel))
        .route("/writing", get(writing).put(set_writing))
        .route("/writing/signature", put(set_signature))
        .route("/view", get(view).put(set_view))
}

#[derive(Serialize)]
struct PeopleView {
    people: Vec<PersonView>,
    /// Every name after the @ that's only this server's, such as one it
    /// had before. An address there that nobody has goes nowhere.
    hosts: BTreeSet<String>,
    /// Whether mail can go to people on other servers.
    outside: bool,
    /// People on other servers that the person has written to, the latest
    /// first.
    known: Vec<Person>,
    /// The person's other addresses here they can send from, such as
    /// aliases.
    sends_from: Vec<String>,
    /// Groups' addresses, which reach everyone in them.
    groups: Vec<GroupAddress>,
    /// Domains where an address nobody has still reaches someone.
    caught: Vec<String>,
}

#[derive(Serialize)]
struct GroupAddress {
    address: String,
    /// The group's name.
    name: String,
}

#[derive(Serialize)]
struct PersonView {
    /// Their account, for their picture.
    id: accordion_types::UserId,
    name: String,
    address: String,
    /// Every address that reaches them, in lowercase.
    all: BTreeSet<String>,
    /// Whether it's the signed-in person.
    me: bool,
}

/// `GET /people`: everyone on this server, by name, with the address mail
/// reaches them at, and who the person writes to elsewhere.
async fn people(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<PeopleView>, ApiError> {
    let directory = state.addresses.directory().await?;
    let people = directory
        .people()
        .into_iter()
        .map(|one| PersonView {
            me: one.id == me.user.id,
            id: one.id,
            name: one.name,
            address: one.address,
            all: one.all,
        })
        .collect();
    Ok(Json(PeopleView {
        people,
        outside: directory.sends_outside(),
        hosts: directory.only_here(),
        known: state.store.known(me.user.id).await?,
        sends_from: directory.other_addresses(&me.user),
        groups: directory
            .group_addresses()
            .into_iter()
            .map(|(address, name)| GroupAddress { address, name })
            .collect(),
        caught: directory.caught(),
    }))
}

#[derive(Serialize)]
struct DraftView {
    id: MessageId,
    /// Its conversation.
    conversation: ThreadId,
    version: i64,
    #[serde(flatten)]
    draft: Draft,
    files: Vec<FileView>,
    /// Why it wasn't sent when it was due, until it's changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<String>,
}

/// A file in a draft. What's in it is at `/messages/{draft}/parts/{number}`.
#[derive(Serialize)]
struct FileView {
    number: u32,
    name: String,
    content_type: String,
    size: u64,
    /// Whether it's a picture in the text, which shows it as
    /// `cid:{content_id}`.
    inline: bool,
    content_id: String,
}

impl FileView {
    fn new(draft: MessageId, file: DraftFile) -> Self {
        Self {
            content_id: file.content_id(draft),
            number: file.number,
            name: file.name,
            content_type: file.content_type,
            size: file.size,
            inline: file.inline,
        }
    }
}

impl DraftView {
    fn new(saved: Saved) -> Self {
        Self {
            id: saved.id,
            conversation: saved.thread,
            version: saved.version,
            problem: saved.problem,
            draft: saved.draft,
            files: saved
                .files
                .into_iter()
                .map(|file| FileView::new(saved.id, file))
                .collect(),
        }
    }
}

/// `POST /drafts`: keeps a new draft. One that forwards a message takes the
/// message's attachments.
async fn new_draft(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(draft): Json<Draft>,
) -> Result<(StatusCode, Json<DraftView>), ApiError> {
    let from = state.addresses.of(&me.user).await?.person();
    let forwards = match &draft.answers {
        // Also refuses a message that isn't theirs.
        Some(answers) => {
            let message = state.store.message(me.user.id, answers.message).await?;
            (answers.how == How::Forward).then_some(message)
        }
        None => None,
    };
    let saved = state.store.new_draft(me.user.id, from, draft).await?;
    let id = saved.id;
    if let Some(message) = forwards
        && let Err(err) = state.forward_files(&message, &saved, me.user.id).await
    {
        // Nobody should send it without noticing they're missing.
        state.store.drop_draft(me.user.id, id).await?;
        return Err(err);
    }
    let saved = state.store.draft(me.user.id, id).await?;
    Ok((StatusCode::CREATED, Json(DraftView::new(saved))))
}

/// `GET /drafts/{id}`: a draft, to go on writing. One a mail app saved
/// becomes one of Mail's own, with an ID of its own.
async fn draft(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MessageId>,
) -> Result<Json<DraftView>, ApiError> {
    let saved = match state.store.draft(me.user.id, id).await {
        Err(Error::NoDraft) => state.adopt(&me.user, id).await?,
        other => other?,
    };
    Ok(Json(DraftView::new(saved)))
}

impl MailState {
    /// Makes a draft a mail app saved in Drafts into one of Mail's own, in
    /// the same conversation, with its text, pictures, and files. The
    /// app's message goes once the new draft is whole.
    async fn adopt(&self, user: &User, id: MessageId) -> Result<Saved, ApiError> {
        let owner = user.id;
        let message = match self.store.message(owner, id).await {
            Err(Error::NotFound) => return Err(Error::NoDraft.into()),
            other => other?,
        };
        let drafts = self.store.mailbox(owner, Role::Drafts).await?;
        if !message.mailboxes.contains(&drafts) {
            return Err(Error::NoDraft.into());
        }
        let read = match read(&message) {
            Some(read) => read.clone(),
            None => {
                let contents = self.store.contents(message.hash).await?;
                self.read_now(&contents).await.unwrap_or_default()
            }
        };
        let name = MessageId::generate().as_uuid().simple().to_string();
        let answer = self.run(&message, &[QUOTE_COMMAND, &name, FORWARD]).await?;
        let quoted: Quoted = serde_json::from_slice(&answer).map_err(|err| {
            tracing::warn!(%err, message = %message.id, "the sandbox answered with something else");
            ApiError::server_problem()
        })?;
        let me = self.addresses.of(user).await?.person();
        let from = read
            .from
            .first()
            .map(|from| from.address.clone())
            .filter(|address| !address.eq_ignore_ascii_case(&me.address));
        let draft = Draft {
            to: read.to.clone(),
            cc: read.cc.clone(),
            bcc: read.bcc.clone(),
            subject: read.subject.clone(),
            html: quoted.html.clone(),
            text: quoted.text.clone(),
            answers: None,
            from,
            sign: false,
        };
        let saved = self
            .store
            .new_draft_in(owner, me.clone(), draft, Some(message.thread))
            .await?;
        if let Err(err) = self
            .adopt_files(owner, &message, &read, &quoted, &saved, me)
            .await
        {
            // The app's draft stays, whole.
            self.store.drop_draft(owner, saved.id).await?;
            return Err(err);
        }
        match self.store.drop_app_draft(owner, id).await {
            Ok(()) | Err(Error::NotFound) => {}
            Err(err) => return Err(err.into()),
        }
        Ok(self.store.draft(owner, saved.id).await?)
    }

    /// Gives an adopted draft its pictures, shown where the app's text
    /// showed them, and its files.
    async fn adopt_files(
        &self,
        owner: UserId,
        message: &Message,
        read: &Read,
        quoted: &Quoted,
        saved: &Saved,
        me: Person,
    ) -> Result<(), ApiError> {
        let mut html = saved.draft.html.clone();
        for (part, shown_as) in &quoted.pictures {
            let file = attachment(message, *part)?;
            let Some(kind) = picture_type(&file.content_type) else {
                continue;
            };
            let added = NewFile {
                name: name_of(&file),
                content_type: kind.to_owned(),
                inline: true,
                contents: self.part(message, owner, *part).await?,
            };
            let added = self.store.add_draft_file(owner, saved.id, added).await?;
            html = html.replace(
                &format!("cid:{shown_as}"),
                &format!("cid:{}", added.content_id(saved.id)),
            );
        }
        for file in read.attachments.iter().filter(|file| !file.shown) {
            let added = NewFile {
                name: name_of(file),
                content_type: content_type(&file.content_type),
                inline: false,
                contents: self.part(message, owner, file.part).await?,
            };
            self.store.add_draft_file(owner, saved.id, added).await?;
        }
        if html != saved.draft.html {
            let draft = Draft {
                html,
                ..saved.draft.clone()
            };
            self.store
                .save_draft(owner, me, saved.id, saved.version, draft)
                .await?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Save {
    /// The version it was changed from.
    version: i64,
    #[serde(flatten)]
    draft: Draft,
}

#[derive(Serialize)]
struct SavedView {
    version: i64,
}

/// `PUT /drafts/{id}`: saves a draft. If another window saved it since
/// `version`, the answer is "precondition failed", and it stays as it is.
async fn save_draft(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MessageId>,
    Json(save): Json<Save>,
) -> Result<Json<SavedView>, ApiError> {
    let from = state.addresses.of(&me.user).await?.person();
    let version = state
        .store
        .save_draft(me.user.id, from, id, save.version, save.draft)
        .await?;
    Ok(Json(SavedView { version }))
}

/// `DELETE /drafts/{id}`: deletes a draft for good, for one that's empty
/// again. Others go to Trash, with `POST /changes`.
async fn drop_draft(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MessageId>,
) -> Result<StatusCode, ApiError> {
    state.store.drop_draft(me.user.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// Files.

#[derive(Deserialize)]
struct FileQuery {
    name: String,
    /// Set for a picture in the text.
    inline: Option<String>,
}

/// `POST /drafts/{id}/files?name=…`: adds a file, which is the request's
/// body. With `inline=1`, it's a picture for the text.
async fn add_file(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MessageId>,
    Query(query): Query<FileQuery>,
    headers: HeaderMap,
    contents: Bytes,
) -> Result<(StatusCode, Json<FileView>), ApiError> {
    let said = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let content_type = content_type(said);
    let inline = query.inline.is_some();
    if inline && picture_type(&content_type).is_none() {
        return Err(bad_request(
            "Only PNG, JPEG, GIF, and WebP pictures can go in the text. Attach this file instead.",
        ));
    }
    let file = NewFile {
        name: named(&query.name, &content_type),
        content_type,
        inline,
        contents: contents.into(),
    };
    let file = state.store.add_draft_file(me.user.id, id, file).await?;
    Ok((StatusCode::CREATED, Json(FileView::new(id, file))))
}

fn named(name: &str, content_type: &str) -> String {
    name_of(&crate::message::Attachment {
        part: 0,
        name: Some(file_name(name)),
        content_type: content_type.to_owned(),
        size: 0,
        content_id: None,
        shown: false,
    })
}

#[derive(Deserialize)]
struct FromDrive {
    items: Vec<ItemId>,
}

/// `POST /drafts/{id}/files/drive`: adds copies of files in Drive that the
/// person can open.
async fn add_from_drive(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MessageId>,
    Json(chosen): Json<FromDrive>,
) -> Result<(StatusCode, Json<Vec<FileView>>), ApiError> {
    let storage = state.storage.acting_as(actor(&me));
    let mut added = Vec::new();
    for item in chosen.items {
        if storage.access(me.user.id, item).await?.is_none() {
            return Err(ApiError::not_found());
        }
        let found = storage.item(item).await?.ok_or_else(ApiError::not_found)?;
        let mut contents = Vec::new();
        storage
            .open_file(item)
            .await?
            .take(MAX_FILES_SIZE + 1)
            .read_to_end(&mut contents)
            .await
            .map_err(storage_problem)?;
        let content_type = type_of(&found.name).to_owned();
        let file = NewFile {
            name: named(&found.name, &content_type),
            content_type,
            inline: false,
            contents,
        };
        let file = state.store.add_draft_file(me.user.id, id, file).await?;
        added.push(FileView::new(id, file));
    }
    Ok((StatusCode::CREATED, Json(added)))
}

fn storage_problem(err: std::io::Error) -> ApiError {
    accordion_core::storage::Error::from(err).into()
}

/// What kind of file a name says it is, for the ones mail programs show or
/// open by their type. The rest go by their names.
fn type_of(name: &str) -> &'static str {
    let extension = name.rsplit_once('.').map(|(_, it)| it.to_ascii_lowercase());
    match extension.as_deref().unwrap_or_default() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" => "image/heic",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "txt" | "md" => "text/plain",
        "html" | "htm" => "text/html",
        "csv" => "text/csv",
        "ics" => "text/calendar",
        "vcf" => "text/vcard",
        "zip" => "application/zip",
        "mp3" => "audio/mpeg",
        "mp4" => "video/mp4",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        _ => "application/octet-stream",
    }
}

/// `DELETE /drafts/{id}/files/{number}`: takes a file out.
async fn remove_file(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path((id, number)): Path<(MessageId, u32)>,
) -> Result<StatusCode, ApiError> {
    state
        .store
        .remove_draft_file(me.user.id, id, number)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

impl MailState {
    /// Gives a draft the attachments of the message it forwards. Pictures
    /// in the message's text go with the text.
    async fn forward_files(
        &self,
        message: &Message,
        draft: &Saved,
        owner: accordion_types::UserId,
    ) -> Result<(), ApiError> {
        let found = read(message).map(|read| read.attachments.clone());
        for file in found.into_iter().flatten().filter(|file| !file.shown) {
            let contents = self.part(message, owner, file.part).await?;
            let content_type = content_type(&file.content_type);
            let file = NewFile {
                name: name_of(&file),
                content_type,
                inline: false,
                contents,
            };
            self.store.add_draft_file(owner, draft.id, file).await?;
        }
        Ok(())
    }

    /// The message a draft answers, for putting under its text.
    async fn quote(
        &self,
        owner: accordion_types::UserId,
        answers: &Answers,
    ) -> Result<(Message, Quoted, Vec<File>), ApiError> {
        let message = match self.store.message(owner, answers.message).await {
            Err(Error::NotFound) => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "The message you're answering was deleted. Remove the quoted text, then send \
                     again.",
                ));
            }
            other => other?,
        };
        let name = MessageId::generate().as_uuid().simple().to_string();
        let answer = match answers.how {
            How::Forward => self.run(&message, &[QUOTE_COMMAND, &name, FORWARD]).await?,
            How::Reply => self.run(&message, &[QUOTE_COMMAND, &name]).await?,
        };
        let quoted: Quoted = serde_json::from_slice(&answer).map_err(|err| {
            tracing::warn!(%err, message = %message.id, "the sandbox answered with something else");
            ApiError::server_problem()
        })?;
        let mut pictures = Vec::new();
        for (part, content_id) in &quoted.pictures {
            let file = attachment(&message, *part)?;
            let Some(kind) = picture_type(&file.content_type) else {
                continue;
            };
            pictures.push(File {
                name: name_of(&file),
                content_type: kind.to_owned(),
                content_id: content_id.clone(),
                contents: self.part(&message, owner, *part).await?,
            });
        }
        Ok((message, quoted, pictures))
    }
}

// Sending.

#[derive(Deserialize)]
struct Send {
    /// The version that's sent: the last one saved.
    version: i64,
    /// When it goes, as a browser writes a time, for one that waits until
    /// then. Without it, it goes once the time to undo it has gone.
    #[serde(default)]
    at: Option<String>,
}

#[derive(Serialize)]
struct SentView {
    /// Its conversation.
    conversation: ThreadId,
    /// When it goes, for one that waits.
    #[serde(skip_serializing_if = "Option::is_none")]
    send_at: Option<String>,
}

/// `POST /drafts/{id}/send`: sends a draft, once the time to undo it has
/// gone, or at the time asked for. Everything that would stop it going is
/// found now.
async fn send(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MessageId>,
    Json(send): Json<Send>,
) -> Result<Json<SentView>, ApiError> {
    let owner = me.user.id;
    let undo = state
        .store
        .db
        .read(move |conn| later::writing(conn, owner))
        .await
        .map_err(Error::from)?
        .undo_seconds;
    let waits = send.at.is_some() || undo > 0;
    let outgoing = state
        .outgoing(&me.user, id, send.version, false, waits)
        .await?;
    if !waits {
        let conversation = state.store.send(owner, outgoing).await?;
        return Ok(Json(SentView {
            conversation,
            send_at: None,
        }));
    }
    let conversation = state.store.draft(owner, id).await?.thread;
    let send_at = state.store.hold(owner, id, send.version, send.at).await?;
    Ok(Json(SentView {
        conversation,
        send_at: Some(send_at),
    }))
}

/// `POST /drafts/{id}/cancel`: makes a message that's waiting to be sent a
/// draft again. One that's gone already is "not found".
async fn cancel(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<MessageId>,
) -> Result<Json<DraftView>, ApiError> {
    let owner = me.user.id;
    match state.store.cancel_send(owner, id).await {
        Err(Error::NoDraft) => {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "It's sent already."));
        }
        other => other?,
    }
    Ok(Json(DraftView::new(state.store.draft(owner, id).await?)))
}

impl MailState {
    /// Makes the message a draft says, as it'd go now, and works out where
    /// it goes. `due` for one that waited. With `checking`, it isn't read,
    /// since it won't go yet.
    pub(crate) async fn outgoing(
        &self,
        me: &accordion_core::identity::User,
        id: MessageId,
        version: i64,
        due: bool,
        checking: bool,
    ) -> Result<Outgoing, ApiError> {
        let owner = me.id;
        let saved = self.store.draft(owner, id).await?;
        if saved.version != version {
            return Err(Error::DraftChanged.into());
        }
        let Draft {
            mut to,
            mut cc,
            mut bcc,
            subject,
            mut html,
            mut text,
            answers,
            from: chosen,
            sign,
        } = saved.draft;
        self.addresses.remember().await?;
        let directory = self.addresses.directory().await?;
        let own = directory.of(me);
        // One of the person's other addresses here, such as an alias.
        let alias = chosen
            .as_deref()
            .and_then(|chosen| directory.sends_from(owner, chosen));
        // From an account elsewhere, it goes through that account's server.
        let account = match chosen.filter(|chosen| alias.is_none() && !own.all.contains(chosen)) {
            Some(chosen) => Some(self.store.account_at(owner, &chosen).await?.ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!(
                        "{chosen} isn't one of your accounts anymore. Choose another From address."
                    ),
                )
            })?),
            None => None,
        };
        if to.is_empty() && cc.is_empty() && bcc.is_empty() {
            return Err(bad_request("Add someone to send this to."));
        }
        let going = destinations(
            &directory,
            owner,
            [&mut to, &mut cc, &mut bcc],
            account.is_some(),
        )
        .map_err(|message| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, message))?;
        let mut files = Vec::new();
        for file in saved.files {
            let content_id = file.content_id(id);
            // A picture that was taken out of the text again doesn't go.
            if !file.inline || html.contains(&content_id) {
                files.push((
                    file.inline,
                    File {
                        contents: self.store.contents(file.hash).await?,
                        name: file.name,
                        content_type: file.content_type,
                        content_id,
                    },
                ));
            }
        }
        let (pictures, attachments): (Vec<_>, Vec<_>) = files.into_iter().partition(|(it, _)| *it);
        let mut pictures: Vec<File> = pictures.into_iter().map(|(_, file)| file).collect();

        // The signature goes under the text, over what it quotes.
        if sign {
            let address = account
                .as_ref()
                .map(|account| account.address.clone())
                .unwrap_or_default();
            let signatures = self
                .store
                .db
                .read(move |conn| later::signatures(conn, owner))
                .await
                .map_err(Error::from)?;
            if let Some(signature) = signatures.get(&address) {
                later::sign(&mut html, &mut text, signature);
            }
        }

        let mut answered = Vec::new();
        if let Some(answers) = &answers {
            let original = if answers.quote {
                let (original, quote, quoted_pictures) = self.quote(owner, answers).await?;
                put_under(&mut html, &mut text, answers, &quote);
                pictures.extend(quoted_pictures);
                Some(original)
            } else {
                self.store.message(owner, answers.message).await.ok()
            };
            if let Some(read) = original.as_ref().and_then(read) {
                answered.clone_from(&read.replies_to);
                answered.extend(read.message_id.clone());
            }
        }

        let sent = MessageId::generate();
        let mut from = own.person();
        let mut host = directory.main().to_owned();
        if let Some(alias) = alias {
            host = alias
                .rsplit_once('@')
                .map_or(host, |(_, domain)| domain.to_owned());
            from.address = alias;
        }
        if let Some(account) = &account {
            host = account
                .address
                .rsplit_once('@')
                .map_or(host, |(_, domain)| domain.to_owned());
            from = Person {
                name: account.name.clone().or(from.name),
                address: account.address.clone(),
            };
        }
        let message_id = format!("{}@{host}", sent.as_uuid());
        let contents = Letter {
            id: message_id.clone(),
            from: from.clone(),
            to,
            cc,
            bcc,
            subject,
            answers: answered,
            html,
            text,
            pictures,
            attachments: attachments.into_iter().map(|(_, file)| file).collect(),
            automatic: false,
        }
        .write();
        if contents.len() as u64 > MAX_MESSAGE {
            return Err(Error::TooLarge.into());
        }
        // Read once, for everyone who gets it.
        let read = match checking {
            true => None,
            false => self.read_now(&contents).await,
        };
        let to_self = going.here.iter().any(|(one, _)| *one == owner);
        Ok(Outgoing {
            draft: Some(id),
            version,
            id: sent,
            contents,
            read,
            to: going
                .here
                .into_iter()
                .filter(|(one, _)| *one != owner)
                .collect(),
            to_self,
            from: from.address,
            outside: going.outside,
            via: account.map(|account| (account.id, message_id)),
            due,
        })
    }
}

// How someone writes.

#[derive(Serialize)]
struct WritingView {
    #[serde(flatten)]
    writing: Writing,
    /// The choices for how long sending can be undone, in seconds.
    undo_choices: [u32; 5],
    /// Signatures by address: "" for the person's own here.
    signatures: std::collections::BTreeMap<String, String>,
}

/// `GET /writing`: how the person writes, with their signatures.
async fn writing(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<WritingView>, ApiError> {
    let owner = me.user.id;
    let (writing, signatures) = state
        .store
        .db
        .read(move |conn| {
            Ok::<_, Error>((
                later::writing(conn, owner)?,
                later::signatures(conn, owner)?,
            ))
        })
        .await?;
    Ok(Json(WritingView {
        writing,
        undo_choices: later::UNDO_CHOICES,
        signatures,
    }))
}

/// `PUT /writing`: how long sending can be undone, and whether answers are
/// signed.
async fn set_writing(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(writing): Json<Writing>,
) -> Result<StatusCode, ApiError> {
    later::set_writing(&state.store.db, me.user.id, writing)
        .await?
        .ok_or_else(|| bad_request("Choose one of the times for undoing."))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Signature {
    /// An account elsewhere's address, or none for the person's own here.
    #[serde(default)]
    address: Option<String>,
    /// Empty takes it away.
    text: String,
}

/// `PUT /writing/signature`: the signature for one of the addresses the
/// person sends from.
async fn set_signature(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(signature): Json<Signature>,
) -> Result<StatusCode, ApiError> {
    let owner = me.user.id;
    if signature.text.chars().count() > later::MAX_SIGNATURE {
        return Err(bad_request("Signatures can be up to 10,000 characters."));
    }
    let address = match signature.address {
        Some(address) => {
            let address = address.trim().to_lowercase();
            if state.store.account_at(owner, &address).await?.is_none() {
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "That isn't one of your accounts.",
                ));
            }
            address
        }
        None => String::new(),
    };
    later::set_signature(&state.store.db, owner, address, signature.text).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Who a message goes to, each once, however often they're named.
#[derive(Default)]
pub(crate) struct Going {
    /// People on this server.
    pub here: Vec<(accordion_types::UserId, Person)>,
    /// People on others, each with their domain as DNS has it.
    pub outside: Vec<(Person, String)>,
}

/// Works out where a message goes. Gives people on this server their names
/// where the message has none. Says why it can't go, if it can't.
pub(crate) fn destinations(
    directory: &Directory,
    sender: accordion_types::UserId,
    lists: [&mut Vec<Person>; 3],
    through_account: bool,
) -> Result<Going, String> {
    let refuse = |message: String| message;
    let mut going = Going::default();
    let mut outside = BTreeSet::new();
    // A group of only the sender still takes the message.
    let mut grouped = false;
    for person in lists.into_iter().flatten() {
        let address = &person.address;
        match directory.find(address) {
            Destination::Local(local) => {
                if person.name.is_none() {
                    person.name = Some(local.name);
                }
                if !going.here.iter().any(|(id, _)| *id == local.id) {
                    going.here.push((local.id, person.clone()));
                }
            }
            // Everyone in the group but the sender, who has it in Sent.
            Destination::Group { name, members } => {
                if person.name.is_none() {
                    person.name = Some(name);
                }
                for member in members {
                    if member.id != sender && !going.here.iter().any(|(id, _)| *id == member.id) {
                        going.here.push((member.id, person.clone()));
                    }
                }
                grouped = true;
            }
            // Mail there goes by the older rules, which have no way to
            // write it. Nearly no address is like that.
            Destination::Outside(_) if !address.rsplit('@').nth(1).unwrap_or("").is_ascii() => {
                return Err(refuse(format!(
                    "Mail can't go to {address} yet, because it has letters that older mail \
                     servers don't know."
                )));
            }
            Destination::Outside(domain) => {
                if outside.insert(address.to_lowercase()) {
                    going.outside.push((person.clone(), domain));
                }
            }
            Destination::Nobody => {
                return Err(refuse(format!(
                    "Nobody here has the address {address}. Check the spelling."
                )));
            }
            // An account elsewhere sends anywhere.
            Destination::Elsewhere if through_account => {
                let domain = address
                    .rsplit_once('@')
                    .and_then(|(_, host)| crate::domains::plain_domain(&host.to_lowercase()))
                    .unwrap_or_default();
                if outside.insert(address.to_lowercase()) {
                    going.outside.push((person.clone(), domain));
                }
            }
            Destination::Elsewhere => {
                return Err(refuse(format!(
                    "{address} isn't on this server. To write to anyone, an admin adds a domain \
                     in Settings, under Mail."
                )));
            }
            Destination::Invalid => {
                return Err(refuse(format!("\"{address}\" isn't an email address.")));
            }
        }
    }
    if going.here.is_empty() && going.outside.is_empty() && !grouped {
        return Err("Add someone to send this to.".to_owned());
    }
    Ok(going)
}

impl MailState {
    /// Reads a message that's about to be sent. If that fails, it's read
    /// later like any other.
    pub(crate) async fn read_now(&self, contents: &[u8]) -> Option<Read> {
        let _turn = self.reads.acquire().await.expect("it's never closed");
        let answer = match self.thumbnails.run_command(&[COMMAND], contents).await {
            Ok(answer) => answer,
            Err(why) => {
                tracing::warn!(%why, "couldn't read a message being sent");
                return None;
            }
        };
        serde_json::from_slice::<Read>(&answer)
            .ok()
            .map(Read::shortened)
    }
}

/// Puts the message that's answered under the answer, as Gmail writes it,
/// so every program folds it away.
fn put_under(html: &mut String, text: &mut String, answers: &Answers, quote: &Quoted) {
    let intro = escaped(answers.intro.trim());
    let over = match text.trim().is_empty() {
        true => String::new(),
        false => format!("{}\n\n", text.trim_end()),
    };
    match answers.how {
        How::Reply => {
            html.push_str(&format!(
                "<br><div class=\"gmail_quote\"><div>{intro}</div><blockquote type=\"cite\" \
                 style=\"margin:0 0 0 .8ex;border-left:1px solid #ccc;padding-left:1ex\">{}\
                 </blockquote></div>",
                quote.html
            ));
            *text = format!("{over}{}\n{}", answers.intro.trim(), quoted(&quote.text));
        }
        How::Forward => {
            html.push_str(&format!(
                "<br><div class=\"gmail_quote\"><div>{intro}</div><br>{}</div>",
                quote.html
            ));
            *text = format!("{over}{}\n\n{}", answers.intro.trim(), quote.text);
        }
    }
}

/// `GET /view`: how the person's Mail looks.
async fn view(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<crate::view::ViewSettings>, ApiError> {
    let owner = me.user.id;
    Ok(Json(
        state
            .store
            .db
            .read(move |conn| crate::view::view(conn, owner))
            .await?,
    ))
}

/// `PUT /view`: changes how it looks, in every browser they use.
async fn set_view(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(view): Json<crate::view::ViewSettings>,
) -> Result<StatusCode, ApiError> {
    crate::view::set_view(&state.store.db, me.user.id, view).await?;
    state.store.hint(crate::view::HINT, me.user.id);
    Ok(StatusCode::NO_CONTENT)
}
