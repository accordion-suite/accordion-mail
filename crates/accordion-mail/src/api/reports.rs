//! Reports other servers send about a domain's mail, for admins: who sent
//! mail as the domain lately, and whether it passed the checks.

use std::net::IpAddr;

use accordion_module::{ApiError, Authenticated};
use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use super::MailState;
use super::domains::admins_only;
use crate::reports::{self, Summary};

pub(super) fn routes() -> Router<MailState> {
    Router::new().route("/domains/{name}/reports", get(one))
}

#[derive(Serialize)]
struct ReportsView {
    /// Where other servers send them.
    address: String,
    /// Whether the domain's mail comes here, so its DMARC record asks for
    /// them. Until then, none come.
    receiving: bool,
    /// How many days they cover.
    days: i64,
    #[serde(flatten)]
    summary: Summary,
    /// Which of the sources is this server.
    here: Option<String>,
}

/// `GET /domains/{name}/reports`
async fn one(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<Json<ReportsView>, ApiError> {
    admins_only(&me)?;
    let domain = state.domain(&name).await?;
    let summary = reports::summary(&state.store.db, &name).await?;
    let here: Option<IpAddr> = state.internet.published().borrow().address;
    Ok(Json(ReportsView {
        address: domain.reports_address(),
        receiving: domain.receiving_at.is_some(),
        days: reports::DAYS,
        summary,
        here: here.map(|address| address.to_string()),
    }))
}
