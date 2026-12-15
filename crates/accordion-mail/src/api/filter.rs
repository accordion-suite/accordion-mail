//! Each person's own choices about spam and pictures: how much their spam
//! filter has learned, and the senders they always see pictures from.

use accordion_module::{ApiError, Authenticated};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::{MailState, bad_request};
use crate::{pictures, spam};

pub(super) fn routes() -> Router<MailState> {
    Router::new()
        .route("/filter", get(filter).delete(start_over))
        .route("/picture-senders", get(senders).post(add_sender))
        .route("/picture-senders/{address}", delete(remove_sender))
}

#[derive(Serialize)]
struct FilterView {
    /// How many messages it learned as spam, and as good.
    spam: i64,
    good: i64,
    /// Whether it moves messages yet.
    ready: bool,
    /// How many of each it needs first.
    needs_spam: i64,
    needs_good: i64,
}

/// `GET /filter`: how much the person's spam filter has learned.
async fn filter(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<FilterView>, ApiError> {
    let learned = spam::standing(&state.store.db, me.user.id).await?;
    Ok(Json(FilterView {
        spam: learned.spam,
        good: learned.good,
        ready: learned.ready(),
        needs_spam: spam::READY_SPAM,
        needs_good: spam::READY_GOOD,
    }))
}

/// `DELETE /filter`: forgets what the filter learned, to start again.
async fn start_over(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<StatusCode, ApiError> {
    spam::forget(&state.store.db, me.user.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /picture-senders`: who the person always sees pictures from.
async fn senders(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<Vec<String>>, ApiError> {
    Ok(Json(pictures::senders(&state.store.db, me.user.id).await?))
}

#[derive(Deserialize)]
struct SenderRequest {
    address: String,
}

/// `POST /picture-senders`: always shows pictures from a sender.
async fn add_sender(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(request): Json<SenderRequest>,
) -> Result<StatusCode, ApiError> {
    let address = request.address.trim();
    if address.len() > 320
        || address.chars().any(|c| c.is_control() || c.is_whitespace())
        || !address
            .rsplit_once('@')
            .is_some_and(|(name, host)| !name.is_empty() && !host.is_empty())
    {
        return Err(bad_request("That isn't an email address."));
    }
    if !pictures::add_sender(&state.store.db, me.user.id, address.to_owned()).await? {
        return Err(bad_request(
            "You always see pictures from as many senders as you can. Remove some in Settings.",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /picture-senders/{address}`: asks before showing a sender's
/// pictures again.
async fn remove_sender(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(address): Path<String>,
) -> Result<StatusCode, ApiError> {
    pictures::remove_sender(&state.store.db, me.user.id, address).await?;
    Ok(StatusCode::NO_CONTENT)
}
