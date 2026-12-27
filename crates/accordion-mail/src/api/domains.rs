//! Setting up domains to send mail from, for admins: their records,
//! everyone's addresses, and whether mail gets out.

use std::net::IpAddr;
use std::time::Duration;

use accordion_core::events::{Action, NewEvent};
use accordion_core::identity::SignedIn;
use accordion_module::auth::actor;
use accordion_module::internet::RecordsError;
use accordion_module::{ApiError, Authenticated};
use accordion_types::{MessageId, UserId};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::{MailState, bad_request};
use crate::addresses::{Destination, SENDER};
use crate::compose::Letter;
use crate::domains::{self, Domain, PlanError, Record};
use crate::message::Person;
use crate::outside::{plain, sent_now};
use crate::relay;
use crate::sign::DomainKey;
use crate::smtp::{self, Outcome, Parcel, Reason};
use crate::store::Error;

pub(super) fn routes() -> Router<MailState> {
    Router::new()
        .route("/domains", get(all).post(add))
        .route("/domains/{name}", get(one).delete(remove))
        .route("/domains/{name}/records", post(change_records))
        .route("/domains/{name}/addresses", get(addresses).put(assign))
        .route("/domains/{name}/main", post(make_main))
        .route("/domains/{name}/test", post(test))
        .route("/sending", get(sending))
}

/// Where mail goes to see that this connection lets any out.
const TRIED: &str = "gmail.com";

/// The live hint that someone's addresses, or anyone's here, changed.
pub(super) const ADDRESSES_HINT: &str = "mail.addresses";

/// How long the page waits to hear whether mail gets out.
const TRY_FOR: Duration = Duration::from_secs(20);

/// How long the page waits for a server to take a test message. Beyond it,
/// browsers and people give up.
const TEST_FOR: Duration = Duration::from_secs(90);

pub(super) fn admins_only(me: &SignedIn) -> Result<(), ApiError> {
    if me.user.role.is_admin() {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "Only admins can set up mail for a domain.",
    ))
}

impl From<PlanError> for ApiError {
    fn from(err: PlanError) -> Self {
        let status = match err {
            PlanError::ManySpf(_) | PlanError::NotManaged => StatusCode::CONFLICT,
            PlanError::Lookup(_) | PlanError::Host(_) => StatusCode::BAD_GATEWAY,
        };
        Self::new(status, err.to_string())
    }
}

impl MailState {
    pub(super) async fn domain(&self, name: &str) -> Result<Domain, ApiError> {
        Ok(domains::find(&self.store.db, name)
            .await?
            .ok_or(Error::NoDomain)?)
    }

    /// The name this server sends from, which needs a name of its own.
    pub(super) fn sender(&self) -> Result<String, ApiError> {
        self.addresses.sender().ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "Give this server an address of its own first, such as cloud.example.com.",
            )
        })
    }

    pub(super) async fn record(&self, me: &SignedIn, domain: &str, change: &str) {
        tracing::info!(user = %me.user.id, %domain, "changed a mail domain: {change}");
        let event = NewEvent::new(Action::MailChanged)
            .details(serde_json::json!({ "domain": domain, "change": change }));
        if let Err(err) = self.events.record(actor(me), event).await {
            tracing::warn!(%err, "couldn't record a change to a mail domain");
        }
        // Everyone's own address may be another one now.
        for member in self.identity.members().await.unwrap_or_default() {
            self.store.hint(ADDRESSES_HINT, member.user.id);
        }
    }
}

#[derive(Serialize)]
struct DomainsView {
    /// The server's own name, or null until it has one.
    server: Option<String>,
    /// The DNS host that has it, such as "Cloudflare".
    dns_host: Option<&'static str>,
    /// Why the address record other servers find this one by isn't right.
    problem: Option<String>,
    domains: Vec<DomainView>,
}

#[derive(Serialize)]
struct DomainView {
    name: String,
    /// Whether people have addresses at it. Until then, it's being set up.
    on: bool,
    /// Whether new messages come from it.
    main: bool,
    last_sent_at: Option<String>,
    /// How many addresses messages from it are waiting to reach.
    waiting: u64,
    /// The relay it falls back on, if any.
    relay: Option<RelaySummary>,
}

#[derive(Serialize)]
struct RelaySummary {
    /// Such as "SMTP2GO".
    name: String,
    /// Whether all mail outside goes through it.
    everything: bool,
    /// Why the last try through it failed, until one works.
    problem: Option<String>,
}

impl DomainView {
    async fn new(state: &MailState, domain: &Domain) -> Result<Self, Error> {
        let relay = relay::find(&state.store.db, &domain.name).await?;
        Ok(Self {
            name: domain.name.clone(),
            on: domain.on,
            main: domain.main,
            last_sent_at: domain.last_sent_at.clone(),
            waiting: domains::waiting(&state.store.db, &domain.name).await?,
            relay: relay.map(|relay| RelaySummary {
                name: relay.name(),
                everything: relay.everything,
                problem: relay.problem,
            }),
        })
    }
}

/// `GET /domains`: every domain, the main one first.
async fn all(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<DomainsView>, ApiError> {
    admins_only(&me)?;
    let mut domains = Vec::new();
    for domain in domains::all(&state.store.db).await? {
        domains.push(DomainView::new(&state, &domain).await?);
    }
    Ok(Json(DomainsView {
        server: state.addresses.server_name(),
        dns_host: state.internet.dns_host(),
        problem: state.internet.published().borrow().problem.clone(),
        domains,
    }))
}

#[derive(Deserialize)]
struct NewDomain {
    name: String,
}

/// `POST /domains`: starts setting up a domain. Nothing about its mail
/// changes yet.
async fn add(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(new): Json<NewDomain>,
) -> Result<(StatusCode, Json<DomainView>), ApiError> {
    admins_only(&me)?;
    state.sender()?;
    let name = domains::plain_domain(&new.name)
        .ok_or_else(|| bad_request("That isn't a domain. Enter one such as example.com."))?;
    if domains::find(&state.store.db, &name).await?.is_some() {
        return Err(Error::DomainTaken.into());
    }
    let key = DomainKey::generate().await.map_err(|err| {
        tracing::error!(%err, "couldn't make a key for a domain");
        ApiError::server_problem()
    })?;
    domains::add(&state.store.db, &name, key).await?;
    // The records name this server, so its address has to be there too.
    state.internet.publish(Some(SENDER));
    state.ears.listen(true);
    state.record(&me, &name, "added").await;
    let domain = state.domain(&name).await?;
    Ok((
        StatusCode::CREATED,
        Json(DomainView::new(&state, &domain).await?),
    ))
}

#[derive(Serialize)]
struct OpenDomainView {
    #[serde(flatten)]
    domain: DomainView,
    /// Whether Accordion can change its records.
    managed: bool,
    records: Vec<Record>,
    /// Where the domain's mail goes now, or null when it goes nowhere.
    mail_at: Option<MailAt>,
}

#[derive(Serialize)]
struct MailAt {
    /// Such as "Google", when the server's name says so.
    service: Option<&'static str>,
    server: String,
}

/// `GET /domains/{name}`: a domain with its records, looked up now.
async fn one(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<Json<OpenDomainView>, ApiError> {
    admins_only(&me)?;
    open(&state, &state.domain(&name).await?).await
}

async fn open(state: &MailState, domain: &Domain) -> Result<Json<OpenDomainView>, ApiError> {
    let sender = state.sender()?;
    let (found, servers) = tokio::join!(
        domain.records(state.internet.as_ref(), &sender),
        state.internet.mail_servers(&domain.name),
    );
    let found = found?;
    let first = servers
        .unwrap_or_default()
        .into_iter()
        .filter(|server| !server.host.is_empty())
        .min_by_key(|server| server.preference);
    Ok(Json(OpenDomainView {
        domain: DomainView::new(state, domain).await?,
        managed: found.managed,
        records: found.records,
        mail_at: first.map(|server| MailAt {
            service: domains::service(&server.host),
            server: server.host,
        }),
    }))
}

/// `POST /domains/{name}/records`: changes the domain's records at the DNS
/// host to what they should be.
async fn change_records(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<Json<OpenDomainView>, ApiError> {
    admins_only(&me)?;
    let domain = state.domain(&name).await?;
    domain
        .change_records(&state.store.db, state.internet.as_ref(), &state.sender()?)
        .await?;
    state.record(&me, &name, "records").await;
    open(&state, &domain).await
}

#[derive(Deserialize)]
struct Removal {
    /// "keep" leaves the domain's records as they are.
    records: Option<String>,
}

#[derive(Serialize)]
struct RemovedView {
    /// Whether the records are still there, for the admin to take out.
    records_left: bool,
}

/// `DELETE /domains/{name}`: takes a domain out, with the records that name
/// this server. Messages stay, and messages still waiting go back to their
/// senders.
async fn remove(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
    Query(removal): Query<Removal>,
) -> Result<Json<RemovedView>, ApiError> {
    admins_only(&me)?;
    let domain = state.domain(&name).await?;
    let keep = removal.records.as_deref() == Some("keep");
    let mut records_left = keep;
    if !keep && let Some(sender) = state.addresses.sender() {
        if let Some(server) = state.addresses.server_name()
            && let Err(RecordsError::Failed(why)) =
                crate::setup::take_away(state.internet.as_ref(), &name, &server).await
        {
            tracing::warn!(%why, domain = %name, "couldn't take mail apps' records out");
        }
        match domain.clear_records(state.internet.as_ref(), &sender).await {
            Ok(()) => {}
            Err(RecordsError::NotManaged) => records_left = true,
            Err(RecordsError::Failed(why)) => {
                return Err(ApiError::new(StatusCode::BAD_GATEWAY, why));
            }
        }
    }
    domains::remove(&state.store.db, &name).await?;
    if domains::all(&state.store.db).await?.is_empty() {
        state.internet.publish(None);
        state.ears.listen(false);
    }
    state.store.leaving.notify_one();
    state.refind.notify_one();
    state.record(&me, &name, "removed").await;
    Ok(Json(RemovedView { records_left }))
}

/// `POST /domains/{name}/main`: has new messages come from this domain.
async fn make_main(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    admins_only(&me)?;
    if !domains::make_main(&state.store.db, &name).await? {
        return Err(Error::NoDomain.into());
    }
    state.record(&me, &name, "main").await;
    Ok(StatusCode::NO_CONTENT)
}

// Addresses.

#[derive(Serialize, Deserialize)]
struct AddressesView {
    people: Vec<AddressView>,
}

#[derive(Serialize, Deserialize)]
struct AddressView {
    id: UserId,
    #[serde(default)]
    display_name: String,
    /// What comes before the @.
    name: String,
}

/// `GET /domains/{name}/addresses`: everyone's address at a domain. Their
/// username, until an admin says otherwise.
async fn addresses(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<Json<AddressesView>, ApiError> {
    admins_only(&me)?;
    state.domain(&name).await?;
    let people = state.addresses.assigned(&name).await?;
    Ok(Json(AddressesView {
        people: people
            .into_iter()
            .map(|one| AddressView {
                id: one.person,
                display_name: one.display_name,
                name: one.name,
            })
            .collect(),
    }))
}

/// `PUT /domains/{name}/addresses`: gives people their addresses. The first
/// time, it turns the domain on, so new messages come from it.
async fn assign(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
    Json(wanted): Json<AddressesView>,
) -> Result<StatusCode, ApiError> {
    admins_only(&me)?;
    let domain = state.domain(&name).await?;
    if !domain.on {
        // Until other servers can check its mail, most would refuse it.
        let found = domain
            .records(state.internet.as_ref(), &state.sender()?)
            .await?;
        if !found.records.iter().all(|record| record.seen) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("The records for {name} aren't there yet. Try again in a few minutes."),
            ));
        }
    }
    let here = state.addresses.assigned(&name).await?;
    let wanted: Vec<(UserId, String)> = wanted
        .people
        .into_iter()
        .filter(|one| here.iter().any(|known| known.person == one.id))
        .map(|one| (one.id, one.name.trim().to_lowercase()))
        .collect();
    state.addresses.assign(&name, wanted).await?;
    state.record(&me, &name, "addresses").await;
    Ok(StatusCode::NO_CONTENT)
}

// Whether mail gets out.

#[derive(Serialize)]
struct SendingView {
    /// Whether this connection reaches other mail servers.
    reaches: bool,
    address: Option<IpAddr>,
    /// The name the address says it has.
    name: Option<String>,
    /// Whether that name leads back to the address, as Google asks of
    /// every server.
    points_back: bool,
    /// Whether the name is one of this server's, rather than the internet
    /// provider's.
    own: bool,
}

/// `GET /sending`: how this server looks to the ones it sends to.
async fn sending(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<SendingView>, ApiError> {
    admins_only(&me)?;
    let sender = state.sender()?;
    let internet = state.internet.as_ref();
    let names = async {
        let published = internet.published().borrow().address;
        let address = match published {
            Some(address) => address,
            // The DNS host set it, and didn't say what it is.
            None => *internet.addresses(&sender).await.ok()?.first()?,
        };
        let name = internet
            .names(address)
            .await
            .ok()
            .and_then(|names| names.into_iter().next());
        let points_back = match &name {
            Some(name) => internet
                .addresses(name)
                .await
                .is_ok_and(|found| found.contains(&address)),
            None => false,
        };
        Some((address, name, points_back))
    };
    let reaches = tokio::time::timeout(TRY_FOR, smtp::greets(internet, TRIED, &sender));
    let (reaches, names) = tokio::join!(reaches, names);
    let (address, name, points_back) = match names {
        Some((address, name, points_back)) => (Some(address), name, points_back),
        None => (None, None, false),
    };
    Ok(Json(SendingView {
        reaches: reaches.unwrap_or(false),
        own: name.as_deref().is_some_and(|name| {
            let server = state.addresses.host();
            name == server || name.ends_with(&format!(".{server}"))
        }),
        address,
        name,
        points_back,
    }))
}

#[derive(Deserialize)]
struct Test {
    to: String,
}

#[derive(Serialize)]
struct TestView {
    /// Whether their server took it. Where it put it, only the person at
    /// the other end sees.
    taken: bool,
    /// Who runs their server, when its name says so.
    service: Option<&'static str>,
    /// Why not: "no_server", "unreachable", "too_large", "said", "insecure",
    /// or "relay".
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<&'static str>,
    /// What their server said.
    #[serde(skip_serializing_if = "Option::is_none")]
    said: Option<String>,
    /// Whether it may work later.
    later: bool,
    /// Whether it went through the domain's relay.
    relayed: bool,
}

/// `POST /domains/{name}/test`: sends a test message now, and says what the
/// other server did with it.
async fn test(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
    Json(test): Json<Test>,
) -> Result<Json<TestView>, ApiError> {
    admins_only(&me)?;
    let domain = state.domain(&name).await?;
    let hello = state.sender()?;
    let to = test.to.trim().to_owned();
    let to_domain = match state.addresses.directory().await?.find(&to) {
        Destination::Outside(domain) => domain,
        Destination::Invalid => {
            return Err(bad_request(
                "Enter an email address, such as sam@gmail.com.",
            ));
        }
        _ => {
            return Err(bad_request(
                "Enter an address on another server, such as one at Gmail.",
            ));
        }
    };
    let people = state.addresses.assigned(&name).await?;
    let from = people
        .into_iter()
        .find(|one| one.person == me.user.id)
        .ok_or_else(ApiError::server_problem)?;
    let from = Person {
        name: Some(me.user.display_name.clone()),
        address: format!("{}@{name}", from.name),
    };
    let letter = Letter {
        id: format!("{}@{name}", MessageId::generate().as_uuid()),
        from: from.clone(),
        to: vec![Person {
            name: None,
            address: to.clone(),
        }],
        subject: format!("Testing mail from {name}"),
        text: format!(
            "Hello,\n\nThis message tests mail from {name}. If you found it in your inbox, \
             sending works. If it was in spam, mark it as not spam, which helps the next \
             one.\n\n{}\n",
            me.user.display_name
        ),
        ..Letter::default()
    };
    let signed = domain.key.sign(&name, &letter.write()).map_err(|err| {
        tracing::error!(%err, domain = %name, "couldn't sign a test message");
        ApiError::server_problem()
    })?;
    let parcel = Parcel {
        hello: &hello,
        from: &from.address,
        domain: &to_domain,
        to: &[plain(&to, &to_domain)],
        message: &signed,
    };
    let sending = relay::send(&state.store.db, state.internet.as_ref(), &name, &parcel);
    let (server, outcome, relayed) = match tokio::time::timeout(TEST_FOR, sending).await {
        Ok(sent) => {
            let sent = sent?;
            let outcome = sent.report.outcomes.into_iter().next();
            (sent.report.server, outcome, sent.relayed)
        }
        Err(_) => (None, None, false),
    };
    let (reason, later) = match outcome.unwrap_or(Outcome::Later(Reason::Unreachable)) {
        Outcome::Taken => {
            sent_now(&state.store, &name).await?;
            (None, false)
        }
        Outcome::Refused(reason) => (Some(reason), false),
        Outcome::Later(reason) => (Some(reason), true),
    };
    let (why, said) = match &reason {
        None => (None, None),
        Some(Reason::NoServer) => (Some("no_server"), None),
        Some(Reason::Unreachable) => (Some("unreachable"), None),
        Some(Reason::TooLarge(_)) => (Some("too_large"), None),
        Some(Reason::Said(said)) => (Some("said"), Some(said.clone())),
        Some(Reason::Insecure) => (Some("insecure"), None),
        Some(Reason::Relay(why)) => (Some("relay"), Some(why.clone())),
    };
    Ok(Json(TestView {
        taken: reason.is_none(),
        service: server.as_deref().and_then(domains::service),
        why,
        said,
        later,
        relayed,
    }))
}
