//! Having a domain's mail come here, for admins: whether mail gets in, a
//! test address to send to from elsewhere, and the domain's MX records.

use accordion_core::identity::SignedIn;
use accordion_module::internet::{LookupError, MailServer, RecordsError};
use accordion_module::{ApiError, Authenticated};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;

use super::MailState;
use super::domains::admins_only;
use crate::domains::{self, Domain, PlanError};
use crate::incoming::{self, TestArrival};

pub(super) fn routes() -> Router<MailState> {
    Router::new()
        .route(
            "/domains/{name}/receiving",
            get(status).post(receive).delete(stop),
        )
        .route("/domains/{name}/receiving/test", post(make_test))
        .route("/domains/{name}/receiving/test/{token}", get(test))
}

/// What other servers find a domain's mail at, when it comes here.
const PREFERENCE: u16 = 10;

#[derive(Serialize)]
struct ReceivingView {
    /// The port the server listens on, while it does.
    port: Option<u16>,
    /// Whether the router forwards port 25, once it's said.
    forwarded: Option<bool>,
    /// Why mail can't get in, if the server knows.
    problem: Option<String>,
    /// The name other servers send this domain's mail to, such as
    /// `mail.home.example.com`.
    host: String,
    /// The public address that name has.
    address: Option<String>,
    /// Since when the domain's mail comes here, or null.
    receiving_since: Option<String>,
    /// Whether Accordion can change the domain's MX records.
    managed: bool,
    /// The domain's MX records, as its name servers have them now.
    mail_servers: Vec<ServerView>,
    /// Whether they send its mail here.
    seen: bool,
}

#[derive(Serialize)]
struct ServerView {
    preference: u16,
    host: String,
    /// Such as "Google".
    service: Option<&'static str>,
}

impl MailState {
    async fn receiving_view(&self, domain: &Domain) -> Result<ReceivingView, ApiError> {
        let host = self.sender_name()?;
        let (records, served) = tokio::join!(
            self.internet.mail_records(&domain.name),
            self.internet.mail_servers_now(&domain.name),
        );
        let (managed, kept) = match records {
            Ok(kept) => (true, Some(kept)),
            Err(RecordsError::NotManaged) => (false, None),
            Err(RecordsError::Failed(why)) => {
                return Err(ApiError::new(StatusCode::BAD_GATEWAY, why));
            }
        };
        // Where the DNS host keeps the records, they're what it has: its
        // name servers take a few seconds to answer with a change just made,
        // so asking them right after Receive mail here found none.
        let served = match kept {
            Some(kept) => Ok(kept),
            None => served,
        };
        let mut servers = match served {
            Ok(servers) => servers,
            Err(LookupError::NoName | LookupError::NoRecord) => Vec::new(),
            Err(LookupError::Failed(_)) => {
                return Err(ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "Accordion couldn't look up {}. Check the server's internet connection, \
                         then try again.",
                        domain.name
                    ),
                ));
            }
        };
        servers.sort_by(|a, b| (a.preference, &a.host).cmp(&(b.preference, &b.host)));
        let seen = points_here(&servers, &host);
        let receiving = self.internet.receiving().borrow().clone();
        let address = self.internet.published().borrow().address;
        Ok(ReceivingView {
            port: receiving.port,
            forwarded: receiving.forwarded,
            problem: receiving.problem,
            host,
            address: address.map(|address| address.to_string()),
            receiving_since: domain.receiving_at.clone(),
            managed,
            seen,
            mail_servers: servers
                .into_iter()
                .filter(|server| !server.host.is_empty())
                .map(|server| ServerView {
                    preference: server.preference,
                    service: domains::service(&server.host),
                    host: server.host,
                })
                .collect(),
        })
    }

    fn sender_name(&self) -> Result<String, ApiError> {
        self.addresses.sender().ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "Give this server an address of its own first, such as cloud.example.com.",
            )
        })
    }

    async fn on_domain(&self, me: &SignedIn, name: &str) -> Result<Domain, ApiError> {
        admins_only(me)?;
        Ok(domains::find(&self.store.db, name)
            .await?
            .ok_or(crate::store::Error::NoDomain)?)
    }
}

/// Whether every server the records name is this one, so no mail goes
/// elsewhere.
fn points_here(servers: &[MailServer], host: &str) -> bool {
    !servers.is_empty()
        && servers
            .iter()
            .all(|server| server.host.eq_ignore_ascii_case(host))
}

/// `GET /domains/{name}/receiving`: whether mail gets in, and where the
/// domain's MX records send it.
async fn status(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<Json<ReceivingView>, ApiError> {
    let domain = state.on_domain(&me, &name).await?;
    Ok(Json(state.receiving_view(&domain).await?))
}

/// `POST /domains/{name}/receiving`: has the domain's mail come here. Where
/// Accordion can change the records, it does, keeping the old ones to put
/// back. Elsewhere, the admin changes them, and this checks they did.
async fn receive(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<Json<ReceivingView>, ApiError> {
    let domain = state.on_domain(&me, &name).await?;
    if !domain.on {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Give everyone an address at this domain first.",
        ));
    }
    let host = state.sender_name()?;
    let wanted = vec![MailServer {
        preference: PREFERENCE,
        host: host.clone(),
    }];
    let before = match state.internet.mail_records(&domain.name).await {
        Ok(before) => {
            if !points_here(&before, &host) {
                state
                    .internet
                    .set_mail_records(&domain.name, wanted)
                    .await
                    .map_err(|err| ApiError::new(StatusCode::BAD_GATEWAY, err.to_string()))?;
            }
            before
                .into_iter()
                .filter(|server| !server.host.eq_ignore_ascii_case(&host))
                .map(|server| (server.preference, server.host))
                .collect()
        }
        Err(RecordsError::NotManaged) => {
            let served = state.internet.mail_servers_now(&domain.name).await;
            if !served.is_ok_and(|servers| points_here(&servers, &host)) {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!(
                        "{} doesn't send its mail here yet. Change its MX records, wait a few \
                         minutes, then try again.",
                        domain.name
                    ),
                ));
            }
            Vec::new()
        }
        Err(RecordsError::Failed(why)) => {
            return Err(ApiError::new(StatusCode::BAD_GATEWAY, why));
        }
    };
    domains::set_receiving(&state.store.db, &domain.name, Some(before)).await?;
    state.record(&me, &domain.name, "receiving").await;
    state.refind.notify_one();
    let domain = state.on_domain(&me, &name).await?;
    state.ask_for_reports(&domain).await;
    Ok(Json(state.receiving_view(&domain).await?))
}

impl MailState {
    /// Has the domain's DMARC record ask for reports here while its mail
    /// comes here, and not otherwise, where Accordion can change it.
    /// Elsewhere, the domain's records page shows the change.
    async fn ask_for_reports(&self, domain: &Domain) {
        let Some(sender) = self.addresses.sender() else {
            return;
        };
        let changed = domain
            .change_records(&self.store.db, self.internet.as_ref(), &sender)
            .await;
        if let Err(err) = changed
            && !matches!(err, PlanError::NotManaged)
        {
            tracing::warn!(%err, domain = %domain.name, "couldn't change where reports go");
        }
    }
}

/// `DELETE /domains/{name}/receiving`: sends the domain's mail where it went
/// before, where Accordion changed the records.
async fn stop(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<Json<ReceivingView>, ApiError> {
    let domain = state.on_domain(&me, &name).await?;
    let host = state.sender_name()?;
    match domain.send_mail_back(state.internet.as_ref(), &host).await {
        Ok(()) | Err(RecordsError::NotManaged) => {}
        Err(RecordsError::Failed(why)) => {
            return Err(ApiError::new(StatusCode::BAD_GATEWAY, why));
        }
    }
    domains::set_receiving(&state.store.db, &domain.name, None).await?;
    state.record(&me, &domain.name, "not_receiving").await;
    state.refind.notify_one();
    let domain = state.on_domain(&me, &name).await?;
    state.ask_for_reports(&domain).await;
    Ok(Json(state.receiving_view(&domain).await?))
}

#[derive(Serialize)]
struct TestView {
    token: String,
    /// The address to send a message to from elsewhere.
    address: String,
}

/// `POST /domains/{name}/receiving/test`: an address to send a message to
/// from another account, to see that mail gets in. It works for an hour,
/// before the domain's mail comes here.
async fn make_test(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<TestView>), ApiError> {
    let domain = state.on_domain(&me, &name).await?;
    let host = state.sender_name()?;
    let token = incoming::make_test(&state.store.db, &domain.name).await?;
    Ok((
        StatusCode::CREATED,
        Json(TestView {
            address: format!("test-{token}@{host}"),
            token,
        }),
    ))
}

#[derive(Serialize)]
struct TestArrivalView {
    /// What came, or null while nothing has.
    arrived: Option<TestArrival>,
}

/// `GET /domains/{name}/receiving/test/{token}`: whether the test message
/// came.
async fn test(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path((name, token)): Path<(String, String)>,
) -> Result<Json<TestArrivalView>, ApiError> {
    let domain = state.on_domain(&me, &name).await?;
    let arrived = incoming::test_arrival(&state.store.db, &domain.name, &token)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "That test is over."))?;
    Ok(Json(TestArrivalView { arrived }))
}
