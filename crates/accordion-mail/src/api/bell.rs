//! The bell's part of Mail: new messages someone hasn't looked at.

use accordion_module::{ApiError, Authenticated};
use accordion_types::{MessageId, ThreadId};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::{MailState, bad_request, read};
use crate::bell::Ringing;
use crate::conversations::MAX_CHANGED;
use crate::message::Person;

pub(super) fn routes() -> Router<MailState> {
    Router::new()
        .route("/bell", get(bell))
        .route("/bell/seen", post(seen))
        .route("/bell/remove", post(remove))
}

/// A conversation with new messages in Inbox.
#[derive(Serialize)]
struct BellView {
    conversation: ThreadId,
    /// Its new messages, newest first.
    messages: Vec<MessageId>,
    /// Who the newest is from, or null when it doesn't say.
    from: Option<Person>,
    subject: String,
    preview: String,
    at: String,
    /// Whether the bell has been opened since the newest came.
    seen: bool,
}

/// `GET /bell`: conversations with new messages, newest first.
async fn bell(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<Vec<BellView>>, ApiError> {
    let mut views: Vec<BellView> = Vec::new();
    for Ringing { message, seen } in state.store.bell(me.user.id).await? {
        if let Some(view) = views
            .iter_mut()
            .find(|view| view.conversation == message.thread)
        {
            view.messages.push(message.id);
            continue;
        }
        let read = read(&message).cloned().unwrap_or_default();
        views.push(BellView {
            conversation: message.thread,
            messages: vec![message.id],
            from: read.from.into_iter().next(),
            subject: read.subject,
            preview: read.preview,
            at: message.received_at,
            seen,
        });
    }
    Ok(Json(views))
}

#[derive(Deserialize)]
struct Messages {
    messages: Vec<MessageId>,
}

impl Messages {
    fn checked(self) -> Result<Vec<MessageId>, ApiError> {
        match self.messages.len() {
            0..=MAX_CHANGED => Ok(self.messages),
            _ => Err(bad_request(
                "That's too many messages at once. Choose fewer.",
            )),
        }
    }
}

/// `POST /bell/seen`: notes that the bell was opened with these in it.
async fn seen(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(chosen): Json<Messages>,
) -> Result<StatusCode, ApiError> {
    state.store.bell_seen(me.user.id, chosen.checked()?).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /bell/remove`: takes these out of the bell. They stay unread.
async fn remove(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(chosen): Json<Messages>,
) -> Result<StatusCode, ApiError> {
    state
        .store
        .bell_remove(me.user.id, chosen.checked()?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
