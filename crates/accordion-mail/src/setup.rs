//! Setting up mail apps (decision 44's **Mail apps**, part 4).
//!
//! Apple devices get a configuration profile with everything in it, the
//! password too, signed with the server's certificate. Thunderbird finds the
//! settings from the address: Mail points `autoconfig.{domain}` here, the
//! server answers for it with a certificate of its own, and Mail serves the
//! file Thunderbird asks for. Other apps that read SRV records (RFC 6186 and
//! RFC 8314) find the server through them. Everything else gets the
//! settings to copy.
//!
//! The records are kept for the server's own name and every domain whose
//! mail comes here, and taken out of a domain whose mail stops coming here,
//! where they still point here.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use accordion_module::Stopping;
use accordion_module::internet::{Internet, RecordsError, ServiceRecord};
use tokio::sync::Notify;

use crate::api::MailState;
use crate::domains;

/// Where mail apps find the server, when it listens where it usually does.
pub(crate) const IMAP_PORT: u16 = 993;
pub(crate) const SMTPS_PORT: u16 = 465;
pub(crate) const SUBMISSION_PORT: u16 = 587;

/// How long a profile's link works, for opening on a phone.
const PROFILE_LIFE: Duration = Duration::from_secs(15 * 60);

/// The most profiles waiting at once, over everyone.
const MAX_PROFILES: usize = 100;

/// The SRV records mail apps look for, by the service each names.
const SERVICES: [(&str, Port); 3] = [
    ("_imaps._tcp", Port::Imap),
    ("_submissions._tcp", Port::Smtps),
    ("_submission._tcp", Port::Submission),
];

#[derive(Clone, Copy)]
enum Port {
    Imap,
    Smtps,
    Submission,
}

impl Port {
    fn number(self) -> u16 {
        match self {
            Self::Imap => IMAP_PORT,
            Self::Smtps => SMTPS_PORT,
            Self::Submission => SUBMISSION_PORT,
        }
    }
}

/// Profiles waiting to be opened, each once, by the token in its link.
#[derive(Clone, Default)]
pub(crate) struct Profiles(Arc<Mutex<Waiting>>);

/// Each profile, by its token, with when it was made.
type Waiting = HashMap<String, (Instant, Vec<u8>)>;

impl Profiles {
    /// Keeps `profile` for one download, and gives the token for its link.
    pub(crate) fn keep(&self, profile: Vec<u8>) -> String {
        let token = token();
        let mut waiting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        waiting.retain(|_, (made, _)| now.duration_since(*made) < PROFILE_LIFE);
        if waiting.len() >= MAX_PROFILES
            && let Some(oldest) = waiting
                .iter()
                .min_by_key(|(_, (made, _))| *made)
                .map(|(token, _)| token.clone())
        {
            waiting.remove(&oldest);
        }
        waiting.insert(token.clone(), (now, profile));
        token
    }

    /// The profile for `token`, if it's still waiting. It's gone after.
    pub(crate) fn take(&self, token: &str) -> Option<Vec<u8>> {
        let mut waiting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (made, profile) = waiting.remove(token)?;
        (made.elapsed() < PROFILE_LIFE).then_some(profile)
    }
}

/// A profile link's token. The profile holds a password, so it's long:
/// about 100 bits.
fn token() -> String {
    const LETTERS: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut bytes = [0u8; 20];
    getrandom::fill(&mut bytes).expect("the system has random numbers");
    bytes
        .iter()
        .map(|b| LETTERS[usize::from(*b) % LETTERS.len()] as char)
        .collect()
}

/// What goes in a profile.
pub(crate) struct Account<'a> {
    pub address: &'a str,
    pub name: &'a str,
    pub host: &'a str,
    pub imap_port: u16,
    pub smtp_port: u16,
    pub password: &'a str,
    /// Names the profile, so setting up the same device again replaces it.
    pub id: &'a str,
}

/// A configuration profile for Apple's Mail, as a property list, not yet
/// signed.
pub(crate) fn profile(account: &Account<'_>) -> Vec<u8> {
    let reversed: Vec<&str> = account.host.rsplit('.').collect();
    let identifier = format!("{}.accordion.mail.{}", reversed.join("."), account.id);
    let address = escape(account.address);
    let host = escape(account.host);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>EmailAccountDescription</key>
			<string>{address}</string>
			<key>EmailAccountName</key>
			<string>{name}</string>
			<key>EmailAccountType</key>
			<string>EmailTypeIMAP</string>
			<key>EmailAddress</key>
			<string>{address}</string>
			<key>IncomingMailServerAuthentication</key>
			<string>EmailAuthPassword</string>
			<key>IncomingMailServerHostName</key>
			<string>{host}</string>
			<key>IncomingMailServerPortNumber</key>
			<integer>{imap_port}</integer>
			<key>IncomingMailServerUseSSL</key>
			<true/>
			<key>IncomingMailServerUsername</key>
			<string>{address}</string>
			<key>IncomingPassword</key>
			<string>{password}</string>
			<key>OutgoingMailServerAuthentication</key>
			<string>EmailAuthPassword</string>
			<key>OutgoingMailServerHostName</key>
			<string>{host}</string>
			<key>OutgoingMailServerPortNumber</key>
			<integer>{smtp_port}</integer>
			<key>OutgoingMailServerUseSSL</key>
			<true/>
			<key>OutgoingMailServerUsername</key>
			<string>{address}</string>
			<key>OutgoingPasswordSameAsIncomingPassword</key>
			<true/>
			<key>PayloadDisplayName</key>
			<string>Mail</string>
			<key>PayloadIdentifier</key>
			<string>{identifier}.account</string>
			<key>PayloadType</key>
			<string>com.apple.mail.managed</string>
			<key>PayloadUUID</key>
			<string>{account_uuid}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>PreventAppSheet</key>
			<false/>
			<key>PreventMove</key>
			<false/>
			<key>SMIMEEnabled</key>
			<false/>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Sets up {address} in Mail.</string>
	<key>PayloadDisplayName</key>
	<string>{address}</string>
	<key>PayloadIdentifier</key>
	<string>{identifier}</string>
	<key>PayloadOrganization</key>
	<string>{host}</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>{profile_uuid}</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
"#,
        name = escape(account.name),
        imap_port = account.imap_port,
        smtp_port = account.smtp_port,
        password = escape(account.password),
        identifier = escape(&identifier),
        account_uuid = uuid::Uuid::new_v4().to_string().to_uppercase(),
        profile_uuid = uuid::Uuid::new_v4().to_string().to_uppercase(),
    )
    .into_bytes()
}

/// Thunderbird's autoconfig file (its `clientConfig` format), for every
/// domain in `domains`, the first named in it. The username is the address,
/// which signs in, whatever it is.
pub(crate) fn autoconfig(domains: &[String], host: &str, ports: (u16, u16, u16)) -> String {
    let (imap, smtps, submission) = ports;
    let first = domains.first().map_or(host, String::as_str);
    let mut names = String::new();
    for domain in domains {
        names.push_str(&format!("    <domain>{}</domain>\n", escape(domain)));
    }
    let host = escape(host);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="{first}">
{names}    <displayName>{host}</displayName>
    <displayShortName>Accordion</displayShortName>
    <incomingServer type="imap">
      <hostname>{host}</hostname>
      <port>{imap}</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>{host}</hostname>
      <port>{smtps}</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </outgoingServer>
    <outgoingServer type="smtp">
      <hostname>{host}</hostname>
      <port>{submission}</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </outgoingServer>
  </emailProvider>
</clientConfig>
"#,
        first = escape(first),
    )
}

/// Text as XML has it inside an element.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Characters XML 1.0 can't carry at all.
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// The SRV records that send mail apps to `server`.
fn records(server: &str, port: Port) -> Vec<ServiceRecord> {
    vec![ServiceRecord {
        priority: 0,
        weight: 1,
        port: port.number(),
        target: server.to_owned(),
    }]
}

/// Points mail apps at `server` for `name`: its SRV records and its
/// `autoconfig` name.
async fn point(internet: &dyn Internet, name: &str, server: &str) -> Result<(), RecordsError> {
    for (service, port) in SERVICES {
        let at = format!("{service}.{name}");
        if internet.service_records(&at).await? != records(server, port) {
            internet
                .set_service_records(&at, records(server, port))
                .await?;
        }
    }
    internet
        .point_here(&format!("autoconfig.{name}"), true)
        .await
}

/// Takes mail apps' records for `name` out, where they point at `server`,
/// so another provider's stay.
pub(crate) async fn take_away(
    internet: &dyn Internet,
    name: &str,
    server: &str,
) -> Result<(), RecordsError> {
    for (service, _) in SERVICES {
        let at = format!("{service}.{name}");
        let found = internet.service_records(&at).await?;
        if !found.is_empty() && found.iter().all(|record| record.target == server) {
            internet.set_service_records(&at, Vec::new()).await?;
        }
    }
    internet
        .point_here(&format!("autoconfig.{name}"), false)
        .await
}

impl MailState {
    /// Points mail apps here for the server's name and each domain whose
    /// mail comes here, takes them away from other domains, and has the
    /// server answer for the `autoconfig` names that worked.
    pub(crate) async fn keep_findable(&self) {
        let Some(server) = self.addresses.server_name() else {
            self.internet.answer_for(Vec::new());
            return;
        };
        let all = match domains::all(&self.store.db).await {
            Ok(all) => all,
            Err(err) => {
                tracing::warn!(%err, "couldn't read the domains for mail apps");
                return;
            }
        };
        let mut found = Vec::new();
        let here = std::iter::once(server.clone()).chain(
            all.iter()
                .filter(|domain| domain.receiving_at.is_some())
                .map(|domain| domain.name.clone()),
        );
        for name in here {
            match point(self.internet.as_ref(), &name, &server).await {
                Ok(()) => found.push(format!("autoconfig.{name}")),
                // Records the admin keeps by hand: the settings page says
                // what to add.
                Err(RecordsError::NotManaged) => {}
                Err(RecordsError::Failed(why)) => {
                    tracing::warn!(%why, %name, "couldn't point mail apps here");
                }
            }
        }
        for domain in all.iter().filter(|domain| domain.receiving_at.is_none()) {
            match take_away(self.internet.as_ref(), &domain.name, &server).await {
                Ok(()) | Err(RecordsError::NotManaged) => {}
                Err(RecordsError::Failed(why)) => {
                    tracing::warn!(%why, domain = %domain.name, "couldn't take mail apps' records out");
                }
            }
        }
        self.internet.answer_for(found);
    }

    /// Whether Thunderbird finds the settings for an address at `domain`.
    pub(crate) fn thunderbird_finds(&self, domain: &str) -> bool {
        let answering = self.internet.answering().borrow().clone();
        answering.ready
            && answering
                .names
                .iter()
                .any(|name| name.strip_prefix("autoconfig.") == Some(domain))
    }
}

/// Keeps mail apps' records while Mail runs: at the start, when the server
/// gets a name, and when a domain's mail starts or stops coming here.
pub(crate) struct Finder {
    state: MailState,
}

impl Finder {
    pub(crate) fn new(state: MailState) -> Self {
        Self { state }
    }

    pub(crate) async fn run(self, stopping: Stopping) {
        let mut names = self.state.addresses.server_changes();
        let refind: Arc<Notify> = self.state.refind.clone();
        let mut stopping = std::pin::pin!(stopping.wait());
        loop {
            names.borrow_and_update();
            self.state.keep_findable().await;
            tokio::select! {
                () = &mut stopping => break,
                Ok(()) = names.changed() => {}
                () = refind.notified() => {}
            }
        }
        self.state.internet.answer_for(Vec::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_open_once() {
        let profiles = Profiles::default();
        let token = profiles.keep(b"profile".to_vec());
        assert_eq!(profiles.take("nothing"), None);
        assert_eq!(profiles.take(&token).as_deref(), Some(&b"profile"[..]));
        assert_eq!(profiles.take(&token), None);

        let old = Instant::now()
            .checked_sub(PROFILE_LIFE + Duration::from_secs(1))
            .unwrap();
        profiles
            .0
            .lock()
            .unwrap()
            .insert("old".into(), (old, b"profile".to_vec()));
        assert_eq!(profiles.take("old"), None, "a link works for 15 minutes");
    }

    #[test]
    fn writes_what_apps_read() {
        let made = profile(&Account {
            address: "sam@example.com",
            name: "Sam <& Co>",
            host: "home.example.com",
            imap_port: 993,
            smtp_port: 465,
            password: "abcd efgh ijkl mnop",
            id: "1234",
        });
        let made = String::from_utf8(made).unwrap();
        assert!(made.contains("<string>Sam &lt;&amp; Co&gt;</string>"));
        assert!(made.contains("<string>com.example.home.accordion.mail.1234</string>"));
        assert!(made.contains("<integer>993</integer>"));
        assert!(made.contains("<string>abcd efgh ijkl mnop</string>"));

        let config = autoconfig(
            &["example.com".to_owned(), "home.example.com".to_owned()],
            "home.example.com",
            (993, 465, 587),
        );
        assert!(config.contains(r#"<emailProvider id="example.com">"#));
        assert!(config.contains("<domain>home.example.com</domain>"));
        assert!(config.contains("<port>587</port>\n      <socketType>STARTTLS</socketType>"));
        assert_eq!(escape("a\u{1}b\"c"), "ab&quot;c");
    }
}
