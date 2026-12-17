//! Each person's inbox tabs: which show, the senders whose mail always
//! goes to one, and how much their sorter has learned.

use std::collections::BTreeMap;

use accordion_module::{ApiError, Authenticated};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::{MailState, bad_request};
use crate::store::Error;
use crate::tabs::{self, Sender, Tab};

pub(super) fn routes() -> Router<MailState> {
    Router::new()
        .route("/tabs", get(view).put(choose))
        .route("/tabs/learned", axum::routing::delete(start_over))
        .route(
            "/tabs/senders/{address}",
            put(set_sender).delete(remove_sender),
        )
}

#[derive(Serialize)]
struct TabsView {
    /// The tabs shown besides Primary, in order. None: tabs are off.
    shown: Vec<Tab>,
    senders: Vec<Sender>,
    /// How many messages of each tab the sorter learned.
    learned: BTreeMap<Tab, i64>,
    /// Whether it sorts yet, rather than the headers alone.
    ready: bool,
}

/// `GET /tabs`.
async fn view(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<TabsView>, ApiError> {
    let owner = me.user.id;
    let (shown, learned) = state
        .store
        .db
        .read(move |conn| Ok::<_, Error>((tabs::shown(conn, owner)?, tabs::learned(conn, owner)?)))
        .await?;
    Ok(Json(TabsView {
        shown,
        senders: tabs::senders(&state.store.db, owner).await?,
        ready: tabs::ready(&learned),
        learned,
    }))
}

#[derive(Deserialize)]
struct Choice {
    /// The tabs to show besides Primary. None turns tabs off.
    shown: Vec<Tab>,
}

/// `PUT /tabs`: which tabs show.
async fn choose(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(choice): Json<Choice>,
) -> Result<StatusCode, ApiError> {
    tabs::set_shown(&state.store.db, me.user.id, choice.shown).await?;
    state.store.tell(me.user.id);
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /tabs/learned`: forgets what the sorter learned.
async fn start_over(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<StatusCode, ApiError> {
    tabs::forget(&state.store.db, me.user.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SenderTab {
    tab: Tab,
}

/// `PUT /tabs/senders/{address}`: mail from the sender goes to a tab from
/// now on.
async fn set_sender(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(address): Path<String>,
    Json(chosen): Json<SenderTab>,
) -> Result<StatusCode, ApiError> {
    let trimmed = address.trim();
    if trimmed.len() > 320 || !trimmed.contains('@') {
        return Err(bad_request("That isn't an email address."));
    }
    if !tabs::set_sender(&state.store.db, me.user.id, address, chosen.tab).await? {
        return Err(bad_request(
            "You've chosen a tab for 1,000 senders. Remove some in Settings first.",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /tabs/senders/{address}`: the sender's mail is sorted as any
/// other again.
async fn remove_sender(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(address): Path<String>,
) -> Result<StatusCode, ApiError> {
    tabs::remove_sender(&state.store.db, me.user.id, address).await?;
    Ok(StatusCode::NO_CONTENT)
}
