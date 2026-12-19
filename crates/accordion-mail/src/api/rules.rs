//! Each person's rules for new mail, and the addresses they forward to.

use accordion_module::{ApiError, Authenticated};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::MailState;
use crate::conversations::Was;
use crate::rules::{Actions, Conditions, Forward, MAX_FORWARDS, MAX_RULES, NewRule, Rule, RuleId};

pub(super) fn routes() -> Router<MailState> {
    Router::new()
        .route("/rules", get(view).post(add))
        .route("/rules/order", put(order))
        .route("/rules/{id}", put(change).delete(remove))
        .route("/rules/{id}/run", post(run))
        .route("/forwards", post(add_forward))
        .route("/forwards/{address}", delete(remove_forward))
        .route("/forwards/{address}/confirm", post(confirm_forward))
}

#[derive(Serialize)]
struct RulesView {
    /// In the order they run.
    rules: Vec<RuleView>,
    forwards: Vec<Forward>,
    /// The most rules, and addresses to forward to, someone can have.
    limit: usize,
    forward_limit: usize,
}

#[derive(Serialize)]
struct RuleView {
    id: RuleId,
    name: String,
    on: bool,
    /// Which messages it's for.
    when: Conditions,
    /// What it does with them.
    then: Actions,
    /// Whether the rules after it leave those messages alone.
    stop: bool,
}

impl From<Rule> for RuleView {
    fn from(rule: Rule) -> Self {
        Self {
            id: rule.id,
            name: rule.name,
            on: rule.on,
            when: rule.when,
            then: rule.then,
            stop: rule.stop,
        }
    }
}

/// `GET /rules`: the person's rules and the addresses they forward to.
async fn view(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<RulesView>, ApiError> {
    let owner = me.user.id;
    Ok(Json(RulesView {
        rules: state
            .store
            .rules(owner)
            .await?
            .into_iter()
            .map(RuleView::from)
            .collect(),
        forwards: state.store.forwards(owner).await?,
        limit: MAX_RULES,
        forward_limit: MAX_FORWARDS,
    }))
}

#[derive(Deserialize)]
struct RuleBody {
    name: String,
    #[serde(default = "turned_on")]
    on: bool,
    when: Conditions,
    then: Actions,
    #[serde(default)]
    stop: bool,
}

fn turned_on() -> bool {
    true
}

impl From<RuleBody> for NewRule {
    fn from(body: RuleBody) -> Self {
        Self {
            name: body.name,
            on: body.on,
            when: body.when,
            then: body.then,
            stop: body.stop,
        }
    }
}

/// `POST /rules`: adds a rule after the others.
async fn add(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(body): Json<RuleBody>,
) -> Result<(StatusCode, Json<RuleView>), ApiError> {
    let directory = state.addresses.directory().await?;
    let rule = state
        .store
        .add_rule(me.user.id, body.into(), directory)
        .await?;
    Ok((StatusCode::CREATED, Json(rule.into())))
}

/// `PUT /rules/{id}`: changes a rule, keeping its place.
async fn change(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<RuleId>,
    Json(body): Json<RuleBody>,
) -> Result<Json<RuleView>, ApiError> {
    let directory = state.addresses.directory().await?;
    let rule = state
        .store
        .change_rule(me.user.id, id, body.into(), directory)
        .await?;
    Ok(Json(rule.into()))
}

/// `DELETE /rules/{id}`.
async fn remove(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<RuleId>,
) -> Result<StatusCode, ApiError> {
    state.store.remove_rule(me.user.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Order {
    /// Every rule, in the order they're to run.
    rules: Vec<RuleId>,
}

/// `PUT /rules/order`: puts the rules in a new order.
async fn order(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(order): Json<Order>,
) -> Result<StatusCode, ApiError> {
    state.store.order_rules(me.user.id, order.rules).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct RanView {
    /// How many messages the rule matched.
    matched: usize,
    /// How they were, for `POST /changes/undo`, when there are few enough.
    was: Option<Vec<Was>>,
}

/// `POST /rules/{id}/run`: does what a rule says to the mail that's
/// already here. It never forwards.
async fn run(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(id): Path<RuleId>,
) -> Result<Json<RanView>, ApiError> {
    let ran = state.store.run_rule(me.user.id, id).await?;
    Ok(Json(RanView {
        matched: ran.matched,
        was: ran.was,
    }))
}

#[derive(Deserialize)]
struct NewForward {
    address: String,
}

/// `POST /forwards`: adds an address rules can forward to. One on another
/// server is sent a code to confirm with.
async fn add_forward(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(new): Json<NewForward>,
) -> Result<(StatusCode, Json<Forward>), ApiError> {
    let directory = state.addresses.directory().await?;
    let forward = state
        .store
        .add_forward(me.user.id, &new.address, directory)
        .await?;
    Ok((StatusCode::CREATED, Json(forward)))
}

#[derive(Deserialize)]
struct Code {
    code: String,
}

/// `POST /forwards/{address}/confirm`: confirms an address with the code
/// sent there.
async fn confirm_forward(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(address): Path<String>,
    Json(code): Json<Code>,
) -> Result<StatusCode, ApiError> {
    state
        .store
        .confirm_forward(me.user.id, &address, &code.code)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /forwards/{address}`: stops forwarding there.
async fn remove_forward(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(address): Path<String>,
) -> Result<StatusCode, ApiError> {
    state.store.remove_forward(me.user.id, &address).await?;
    Ok(StatusCode::NO_CONTENT)
}
