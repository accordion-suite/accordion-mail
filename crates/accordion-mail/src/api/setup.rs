//! Setting up a mail app: what it needs, a mail app password made for it,
//! a profile for Apple devices, and Thunderbird's autoconfig file.

use accordion_core::identity::AppPasswordUse;
use accordion_module::auth::actor;
use accordion_module::{ApiError, Authenticated};
use accordion_types::AppPasswordId;
use axum::extract::{Path, Query, State};
use axum::http::header::HOST;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::{MailState, bad_request};
use crate::domains;
use crate::setup::{self, Account, IMAP_PORT, SMTPS_PORT, SUBMISSION_PORT};

pub(super) fn routes() -> Router<MailState> {
    Router::new()
        .route("/apps", get(view).post(set_up))
        .route("/apps/profiles/{token}", get(profile))
        .route("/autoconfig", get(autoconfig))
}

#[derive(Serialize)]
struct AppsView {
    /// The name apps connect to: the server's, once it has one.
    host: Option<String>,
    /// Whether the server takes mail apps' connections now.
    listening: bool,
    /// Why it can't, if it knows.
    problem: Option<String>,
    imap_port: u16,
    smtps_port: u16,
    submission_port: u16,
    username: String,
    /// The address apps send from, which also signs in.
    address: String,
    /// Whether Thunderbird finds the settings from the address alone.
    thunderbird: bool,
}

impl MailState {
    async fn apps_view(&self, me: &accordion_core::identity::User) -> Result<AppsView, ApiError> {
        let listening = self.internet.apps().borrow().clone();
        let directory = self.addresses.directory().await?;
        let address = directory.of(me).address;
        let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
        Ok(AppsView {
            host: self.addresses.server_name(),
            listening: listening.imap.is_some(),
            problem: listening.problem,
            imap_port: listening.imap.unwrap_or(IMAP_PORT),
            smtps_port: listening.smtps.unwrap_or(SMTPS_PORT),
            submission_port: listening.submission.unwrap_or(SUBMISSION_PORT),
            username: me.username.clone(),
            thunderbird: self.thunderbird_finds(domain),
            address,
        })
    }
}

/// `GET /apps`.
async fn view(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
) -> Result<Json<AppsView>, ApiError> {
    Ok(Json(state.apps_view(&me.user).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    /// iPhone, iPad, or Mac: a profile.
    Apple,
    Thunderbird,
    /// Android and the rest: settings to copy.
    Other,
}

#[derive(Deserialize)]
struct NewApp {
    device_name: String,
    kind: Kind,
}

#[derive(Serialize)]
struct AppPasswordView {
    id: AppPasswordId,
    device_name: String,
}

#[derive(Serialize)]
struct ProfileView {
    /// Opens the profile, once, within 15 minutes.
    link: String,
    /// The link as a QR code, in SVG, for a phone's camera.
    qr_code: String,
    /// Whether it's signed with the server's certificate.
    signed: bool,
}

#[derive(Serialize)]
struct SetUpView {
    #[serde(flatten)]
    apps: AppsView,
    /// The new mail app password, shown once, in groups of four letters.
    password: String,
    app_password: AppPasswordView,
    /// For Apple devices.
    profile: Option<ProfileView>,
}

/// `POST /apps`: makes a mail app password for one device, named after it,
/// and for an Apple device, a profile with it inside. It's a sensitive
/// action, so it needs a sign-in from the last 15 minutes.
async fn set_up(
    State(state): State<MailState>,
    Authenticated(me): Authenticated,
    headers: HeaderMap,
    uri: Uri,
    Json(request): Json<NewApp>,
) -> Result<Json<SetUpView>, ApiError> {
    if !me.recently_authenticated {
        return Err(ApiError::password_needed(
            "For your security, enter your password again before you set up a mail app.",
        ));
    }
    if request.device_name.trim().is_empty() {
        return Err(bad_request("Name the device first."));
    }
    let apps = state.apps_view(&me.user).await?;
    let Some(host) = apps.host.clone() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Give this server an address of its own first, such as cloud.example.com.",
        ));
    };
    let (secret, made) = state
        .identity
        .acting_as(actor(&me))
        .create_app_password(me.user.id, AppPasswordUse::Mail, &request.device_name)
        .await?;
    tracing::info!(user = %me.user.id, app_password = %made.id, "set up a mail app");
    let profile = match request.kind {
        Kind::Apple => {
            let unsigned = setup::profile(&Account {
                address: &apps.address,
                name: &me.user.display_name,
                host: &host,
                imap_port: apps.imap_port,
                smtp_port: apps.smtps_port,
                password: secret.as_str(),
                id: &made.id.to_string(),
            });
            let (bytes, signed) = match state.internet.sign(unsigned.clone()).await {
                Ok(signed) => (signed, true),
                Err(why) => {
                    // Apple's devices install it anyway, marked as not
                    // verified.
                    tracing::warn!(%why, "couldn't sign a profile");
                    (unsigned, false)
                }
            };
            let token = state.profiles.keep(bytes);
            let link = format!(
                "https://{}/api/mail/apps/profiles/{token}",
                asked_for(&headers, &uri).unwrap_or_else(|| host.clone())
            );
            Some(ProfileView {
                qr_code: qr_code(&link)?,
                link,
                signed,
            })
        }
        Kind::Thunderbird | Kind::Other => None,
    };
    Ok(Json(SetUpView {
        apps,
        password: secret.grouped(),
        app_password: AppPasswordView {
            id: made.id,
            device_name: made.device_name,
        },
        profile,
    }))
}

/// The name and port the browser asked for, which the phone can reach too.
fn asked_for(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    uri.authority()
        .map(|authority| authority.as_str().to_owned())
        .or_else(|| Some(headers.get(HOST)?.to_str().ok()?.to_owned()))
}

fn qr_code(text: &str) -> Result<String, ApiError> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::L)
        .map_err(|_| ApiError::server_problem())?;
    Ok(code
        .render::<svg::Color<'_>>()
        .min_dimensions(256, 256)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build())
}

/// `GET /apps/profiles/{token}`: the profile, once. No sign-in, since the
/// phone that opens it isn't signed in: the token is the key.
async fn profile(State(state): State<MailState>, Path(token): Path<String>) -> Response {
    let Some(profile) = state.profiles.take(&token) else {
        return (
            StatusCode::NOT_FOUND,
            "This link was used already, or it's more than 15 minutes old. Set up the device \
             again in Accordion's Mail settings.",
        )
            .into_response();
    };
    (
        [
            ("content-type", "application/x-apple-aspen-config"),
            (
                "content-disposition",
                "attachment; filename=\"Accordion Mail.mobileconfig\"",
            ),
            ("cache-control", "no-store"),
        ],
        profile,
    )
        .into_response()
}

#[derive(Deserialize)]
struct Asked {
    emailaddress: Option<String>,
}

/// `GET /autoconfig`: Thunderbird's file, which the server serves at
/// `autoconfig.{domain}/mail/config-v1.1.xml`. Thunderbird asks before
/// anyone signs in, and it names no one.
async fn autoconfig(
    State(state): State<MailState>,
    Query(asked): Query<Asked>,
) -> Result<Response, ApiError> {
    let Some(host) = state.addresses.server_name() else {
        return Err(ApiError::not_found());
    };
    let mut names: Vec<String> = domains::all(&state.store.db)
        .await?
        .into_iter()
        .filter(|domain| domain.receiving_at.is_some())
        .map(|domain| domain.name)
        .collect();
    names.push(host.clone());
    let wanted = asked
        .emailaddress
        .as_deref()
        .and_then(|address| address.rsplit_once('@'))
        .map(|(_, domain)| domain.trim().to_ascii_lowercase());
    if let Some(at) = wanted.and_then(|wanted| names.iter().position(|name| *name == wanted)) {
        let first = names.remove(at);
        names.insert(0, first);
    }
    let listening = state.internet.apps().borrow().clone();
    let config = setup::autoconfig(
        &names,
        &host,
        (
            listening.imap.unwrap_or(IMAP_PORT),
            listening.smtps.unwrap_or(SMTPS_PORT),
            listening.submission.unwrap_or(SUBMISSION_PORT),
        ),
    );
    Ok((
        [
            ("content-type", "application/xml; charset=utf-8"),
            ("cache-control", "no-cache"),
        ],
        config,
    )
        .into_response())
}
