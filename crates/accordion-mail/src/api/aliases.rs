//! Aliases, groups' addresses, and catch-alls: each person's own aliases,
//! and every address at a domain for admins.

use accordion_module::{ApiError, Authenticated};
use accordion_types::{GroupId, UserId};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::domains::{ADDRESSES_HINT, admins_only};
use super::{MailState, bad_request};
use crate::addresses::Holder;
use crate::aliases::MAX_ALIASES;

pub(super) fn routes() -> Router<MailState> {
    Router::new()
        .route("/aliases", get(mine).post(add_mine))
        .route("/aliases/{address}", delete(remove_mine))
        .route("/domains/{name}/aliases", get(at_domain).post(add))
        .route("/domains/{name}/aliases/{alias}", delete(remove))
        .route("/domains/{name}/catch-all", put(set_catch_all))
}

// The person's own.

#[derive(Serialize)]
struct MineView {
    /// The address their messages come from.
    address: String,
    /// Their aliases, which they can send from too.
    aliases: Vec<String>,
    /// The domains an alias can be at, the main one first.
    domains: Vec<String>,
    /// Groups' addresses that reach them.
    groups: Vec<GroupAddressView>,
    /// The domains whose mail for addresses nobody has reaches them.
    catch_all: Vec<String>,
    /// The most aliases someone can have.
    limit: usize,
}

#[derive(Serialize)]
struct GroupAddressView {
    address: String,
    /// The group's name.
    name: String,
}

/// `GET /aliases`: the person's addresses here.
async fn mine(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<MineView>, ApiError> {
    let directory = state.addresses.directory().await?;
    let own = directory.of(&me.user);
    Ok(Json(MineView {
        address: own.address,
        aliases: own.aliases,
        domains: directory.domains(),
        groups: directory
            .groups_of(me.user.id)
            .into_iter()
            .map(|(address, name)| GroupAddressView { address, name })
            .collect(),
        catch_all: directory.catches_for(me.user.id),
        limit: MAX_ALIASES,
    }))
}

#[derive(Deserialize)]
struct NewAlias {
    /// The whole address, such as "sam.lee@example.com".
    address: String,
}

/// `POST /aliases`: gives the person another address at a domain here.
async fn add_mine(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Json(new): Json<NewAlias>,
) -> Result<StatusCode, ApiError> {
    let address = new.address.trim().to_lowercase();
    let Some((name, domain)) = address.rsplit_once('@') else {
        return Err(bad_request("Type the whole address, with its @."));
    };
    state
        .addresses
        .add_alias(domain, name, Holder::Person(me.user.id))
        .await?;
    state.store.hint(ADDRESSES_HINT, me.user.id);
    Ok(StatusCode::CREATED)
}

/// `DELETE /aliases/{address}`: takes one of the person's aliases away.
/// Mail to it no longer reaches them.
async fn remove_mine(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(address): Path<String>,
) -> Result<StatusCode, ApiError> {
    let address = address.trim().to_lowercase();
    let (name, domain) = address
        .rsplit_once('@')
        .ok_or(crate::store::Error::NoAlias)?;
    state
        .addresses
        .remove_alias(domain, name, Some(me.user.id))
        .await?;
    state.store.hint(ADDRESSES_HINT, me.user.id);
    Ok(StatusCode::NO_CONTENT)
}

// Every address at a domain, for admins.

#[derive(Serialize)]
struct DomainAliasesView {
    aliases: Vec<AliasView>,
    /// Who gets mail for addresses nobody has, if anyone.
    catch_all: Option<UserId>,
    /// Whether the domain's mail comes here, which a catch-all needs.
    receiving: bool,
    limit: usize,
}

#[derive(Serialize)]
struct AliasView {
    /// What comes before the @.
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    person: Option<UserId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<GroupId>,
}

/// `GET /domains/{name}/aliases`: the domain's aliases and groups'
/// addresses, and its catch-all.
async fn at_domain(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
) -> Result<Json<DomainAliasesView>, ApiError> {
    admins_only(&me)?;
    let domain = state.domain(&name).await?;
    let found = state.addresses.domain_aliases(&name).await?;
    Ok(Json(DomainAliasesView {
        aliases: found
            .aliases
            .into_iter()
            .map(|alias| {
                let (person, group) = match alias.holder {
                    Holder::Person(person) => (Some(person), None),
                    Holder::Group(group) => (None, Some(group)),
                };
                AliasView {
                    name: alias.name,
                    person,
                    group,
                }
            })
            .collect(),
        catch_all: found.catch_all,
        receiving: domain.receiving_at.is_some(),
        limit: MAX_ALIASES,
    }))
}

#[derive(Deserialize)]
struct NewDomainAlias {
    /// What comes before the @.
    name: String,
    #[serde(default)]
    person: Option<UserId>,
    #[serde(default)]
    group: Option<GroupId>,
}

/// `POST /domains/{name}/aliases`: gives someone an alias, or a group an
/// address.
async fn add(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
    Json(new): Json<NewDomainAlias>,
) -> Result<StatusCode, ApiError> {
    admins_only(&me)?;
    let holder = match (new.person, new.group) {
        (Some(person), None) => {
            let directory = state.addresses.directory().await?;
            if directory.user(person).is_none() {
                return Err(bad_request("Choose someone who's on this server."));
            }
            Holder::Person(person)
        }
        (None, Some(group)) => {
            if state.identity.group(group).await?.is_none() {
                return Err(bad_request("Choose a group that's on this server."));
            }
            Holder::Group(group)
        }
        _ => return Err(bad_request("Choose a person or a group.")),
    };
    state.addresses.add_alias(&name, &new.name, holder).await?;
    state.record(&me, &name, "aliases").await;
    Ok(StatusCode::CREATED)
}

/// `DELETE /domains/{name}/aliases/{alias}`: takes an alias or a group's
/// address away.
async fn remove(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path((name, alias)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    admins_only(&me)?;
    state.addresses.remove_alias(&name, &alias, None).await?;
    state.record(&me, &name, "aliases").await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CatchAll {
    /// Who gets mail for addresses nobody has, or null for nobody.
    person: Option<UserId>,
}

/// `PUT /domains/{name}/catch-all`: chooses who gets mail for addresses
/// nobody has at the domain, or turns that off.
async fn set_catch_all(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    Path(name): Path<String>,
    Json(catch_all): Json<CatchAll>,
) -> Result<StatusCode, ApiError> {
    admins_only(&me)?;
    if let Some(person) = catch_all.person {
        let directory = state.addresses.directory().await?;
        if directory.user(person).is_none() {
            return Err(bad_request("Choose someone who's on this server."));
        }
    }
    state
        .addresses
        .set_catch_all(&name, catch_all.person)
        .await?;
    let change = match catch_all.person {
        Some(_) => "catch_all",
        None => "no_catch_all",
    };
    state.record(&me, &name, change).await;
    Ok(StatusCode::NO_CONTENT)
}
