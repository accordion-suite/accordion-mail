//! A domain's relay, for admins: the mail company it falls back on when
//! other servers turn this one away, or that takes all its mail outside.

use accordion_module::{ApiError, Authenticated};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::domains::admins_only;
use super::{MailState, bad_request};
use crate::domains::plain_domain;
use crate::relay::{self, Relay, Route, SERVICES, Service};
use crate::smtp;
use crate::store::Error;

pub(super) fn routes() -> Router<MailState> {
    Router::new()
        .route("/domains/{name}/relay", get(one).put(set).delete(remove))
        .route(
            "/domains/{name}/relay/routes/{destination}",
            delete(unroute),
        )
}

#[derive(Serialize)]
struct RelayView {
    /// The relay, without its password, or null when mail goes directly.
    relay: Option<SettingsView>,
    /// The services whose settings Accordion fills in.
    services: &'static [Service],
    /// Domains whose servers turned this one away lately, so the domain's
    /// mail to them goes through the relay.
    routes: Vec<Route>,
}

#[derive(Serialize)]
struct SettingsView {
    name: String,
    service: Option<String>,
    host: String,
    port: u16,
    username: String,
    everything: bool,
    spf: Option<String>,
    /// Why the last try through it failed, until one works.
    problem: Option<String>,
    problem_at: Option<String>,
}

impl From<Relay> for SettingsView {
    fn from(relay: Relay) -> Self {
        Self {
            name: relay.name(),
            service: relay.service,
            host: relay.host,
            port: relay.port,
            username: relay.username,
            everything: relay.everything,
            spf: relay.spf,
            problem: relay.problem,
            problem_at: relay.problem_at,
        }
    }
}

/// `GET /domains/{name}/relay`
async fn one(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<Json<RelayView>, ApiError> {
    admins_only(&me)?;
    view(&state, &name).await
}

async fn view(state: &MailState, name: &str) -> Result<Json<RelayView>, ApiError> {
    state.domain(name).await?;
    let relay = relay::find(&state.store.db, name).await?;
    let routes = match &relay {
        Some(_) => relay::routes(&state.store.db, name).await?,
        None => Vec::new(),
    };
    Ok(Json(RelayView {
        relay: relay.map(SettingsView::from),
        services: &SERVICES,
        routes,
    }))
}

#[derive(Deserialize)]
struct Settings {
    /// One of [`SERVICES`], or null for another.
    service: Option<String>,
    host: String,
    port: u16,
    username: String,
    /// Left out to keep the one there is.
    password: Option<String>,
    everything: bool,
    /// What the domain's SPF record needs for it, if anything, such as
    /// include:spf.example.net. For a service Accordion knows, its own.
    spf: Option<String>,
}

/// `PUT /domains/{name}/relay`: gives the domain a relay, once Accordion
/// has signed in to it.
async fn set(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
    Json(settings): Json<Settings>,
) -> Result<Json<RelayView>, ApiError> {
    admins_only(&me)?;
    state.domain(&name).await?;
    let relay = settings_to_relay(&state, &name, settings).await?;
    let hello = state.sender()?;
    if let Err(why) = smtp::check_relay(state.internet.as_ref(), &relay, &hello).await {
        return Err(ApiError::new(StatusCode::BAD_GATEWAY, why));
    }
    relay::set(&state.store.db, relay).await?;
    state.record(&me, &name, "relay").await;
    view(&state, &name).await
}

async fn settings_to_relay(
    state: &MailState,
    name: &str,
    settings: Settings,
) -> Result<Relay, ApiError> {
    let service = match settings.service.as_deref() {
        None | Some("") => None,
        Some(id) => Some(
            SERVICES
                .iter()
                .find(|service| service.id == id)
                .ok_or_else(|| bad_request("Choose a relay from the list."))?,
        ),
    };
    let host = plain_domain(&settings.host)
        .ok_or_else(|| bad_request("Enter the relay's server, such as smtp.example.com."))?;
    if settings.port == 0 {
        return Err(bad_request("Enter the relay's port, such as 587."));
    }
    let username = settings.username.trim().to_owned();
    if username.is_empty() {
        return Err(bad_request("Enter the username the relay gave you."));
    }
    let password = match settings.password.filter(|password| !password.is_empty()) {
        Some(password) => password,
        None => relay::find(&state.store.db, name)
            .await?
            .map(|kept| kept.password)
            .ok_or_else(|| bad_request("Enter the password the relay gave you."))?,
    };
    let spf = match service {
        Some(service) => service.spf.map(str::to_owned),
        None => match settings.spf.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(term) => Some(relay::spf_term(term).ok_or_else(|| {
                bad_request(
                    "Enter what SPF needs as the relay says, such as include:spf.example.net.",
                )
            })?),
        },
    };
    Ok(Relay {
        domain: name.to_owned(),
        service: service.map(|service| service.id.to_owned()),
        host,
        port: settings.port,
        username,
        password,
        everything: settings.everything,
        spf,
        problem: None,
        problem_at: None,
    })
}

/// `DELETE /domains/{name}/relay`: all the domain's mail goes directly.
async fn remove(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<Json<RelayView>, ApiError> {
    admins_only(&me)?;
    state.domain(&name).await?;
    relay::remove(&state.store.db, &name).await?;
    state.record(&me, &name, "relay_removed").await;
    view(&state, &name).await
}

/// `DELETE /domains/{name}/relay/routes/{destination}`: tries mail to a
/// domain directly again.
async fn unroute(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path((name, destination)): Path<(String, String)>,
) -> Result<Json<RelayView>, ApiError> {
    admins_only(&me)?;
    if !relay::unroute(&state.store.db, &name, &destination).await? {
        return Err(Error::NotFound.into());
    }
    view(&state, &name).await
}
