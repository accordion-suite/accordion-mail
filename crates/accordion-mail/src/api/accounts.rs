//! Each person's accounts elsewhere, such as their Gmail ([`crate::linked`]).

use accordion_module::{ApiError, Authenticated};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::MailState;
use crate::addresses::Destination;
use crate::linked::{AccountView, AddError, Guess, LinkedId, NewAccount, guess};

pub(super) fn routes() -> Router<MailState> {
    Router::new()
        .route("/accounts", get(list).post(add))
        .route("/accounts/guess", get(guessed))
        .route(
            "/accounts/{id}",
            axum::routing::patch(change).delete(remove),
        )
        .route("/accounts/{id}/fetch", post(fetch_now))
}

impl From<AddError> for ApiError {
    fn from(err: AddError) -> Self {
        let status = match err {
            AddError::Address => StatusCode::BAD_REQUEST,
            AddError::Taken | AddError::TooMany => StatusCode::CONFLICT,
            AddError::Refused(_) | AddError::Check(_) => StatusCode::UNPROCESSABLE_ENTITY,
            AddError::NotFound => StatusCode::NOT_FOUND,
            AddError::Store(err) => return err.into(),
        };
        Self::new(status, err.to_string())
    }
}

#[derive(Serialize)]
struct AccountsView {
    accounts: Vec<AccountView>,
}

/// `GET /accounts`.
async fn list(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<AccountsView>, ApiError> {
    Ok(Json(AccountsView {
        accounts: state.store.linked(me.user.id).await?,
    }))
}

#[derive(Deserialize)]
struct Address {
    address: String,
}

/// `GET /accounts/guess?address=`: the service an address is with, and
/// where its servers are.
async fn guessed(
    State(state): State<MailState>,
    Authenticated(_): Authenticated,
    Query(asked): Query<Address>,
) -> Result<Json<Guess>, ApiError> {
    Ok(Json(guess(state.internet.as_ref(), &asked.address).await?))
}

#[derive(Serialize)]
struct Added {
    id: LinkedId,
}

/// `POST /accounts`: adds an account, once its servers let Accordion in.
async fn add(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(new): Json<NewAccount>,
) -> Result<(StatusCode, Json<Added>), ApiError> {
    let directory = state.addresses.directory().await?;
    if let Destination::Local(_) | Destination::Group { .. } = directory.find(&new.address) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "That address is on this server, so its mail is in Mail already.",
        ));
    }
    let hello = state.addresses.host();
    let id = state
        .store
        .link(state.internet.as_ref(), me.user.id, new, &hello)
        .await?;
    Ok((StatusCode::CREATED, Json(Added { id })))
}

#[derive(Deserialize)]
struct Change {
    /// The name mail goes out with. Null for the person's own.
    #[serde(default, deserialize_with = "present")]
    name: Option<Option<String>>,
    #[serde(default)]
    password: Option<String>,
}

/// A field that's there, even as null.
fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(Some)
}

/// `PATCH /accounts/{id}`: a new password, or the name mail goes out with.
async fn change(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<LinkedId>,
    Json(change): Json<Change>,
) -> Result<StatusCode, ApiError> {
    let hello = state.addresses.host();
    state
        .store
        .change_linked(
            state.internet.as_ref(),
            me.user.id,
            id,
            change.name,
            change.password,
            &hello,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /accounts/{id}`: removes an account. Its mail stays.
async fn remove(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<LinkedId>,
) -> Result<StatusCode, ApiError> {
    state.store.unlink(me.user.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /accounts/{id}/fetch`: looks for new mail now.
async fn fetch_now(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<LinkedId>,
) -> Result<StatusCode, ApiError> {
    state.store.fetch_now(me.user.id, id).await?;
    Ok(StatusCode::ACCEPTED)
}
