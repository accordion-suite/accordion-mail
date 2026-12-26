//! Mail apps sending (decision 44): the server's side of a connection on
//! port 465 or 587, whose SMTP the receiver speaks in the sandbox, in its
//! submission mode ([`crate::smtp_in`]).
//!
//! The app signs in with a mail app password. Each message then goes at
//! once, through the same queue as the web's, so rules, the relay, accounts
//! elsewhere, and who it hasn't reached work the same. There's no time to
//! undo it, since an app can't show **Undo**. Its From must be one of the
//! person's addresses, an alias, a catch-all address they get, or an
//! account elsewhere, which sends it through that provider. Mail keeps the
//! copy in Sent itself, and drops the one the app saves there after
//! ([`crate::apps`]).

use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use accordion_core::identity::{AppPasswordUse, User};
use accordion_core::storage;
use accordion_module::internet::AppVisit;
use accordion_types::MessageId;
use mail_builder::headers::date::Date;

use crate::addresses::Destination;
use crate::api::MailState;
use crate::api::writing::destinations;
use crate::apps::Shared;
use crate::drafts::Outgoing;
use crate::frames::{Answer, Ask, Envelope, Hello};
use crate::incoming::{Desk, run_receiver};
use crate::message::{MAX_MESSAGE, Person};
use crate::store::Error;

/// Who signed in on a sending connection.
struct Sender {
    user: User,
    password: String,
}

/// One mail app's connection for sending.
struct Sending<'a> {
    shared: &'a Shared,
    ip: IpAddr,
    signed: Mutex<Option<Sender>>,
}

impl Shared {
    /// Takes a mail app's messages to send, until it hangs up.
    pub(crate) async fn submit(&self, visit: AppVisit) {
        let ip = visit.from.ip();
        let hello = Hello {
            client: ip,
            names: Vec::new(),
            host: self.greeting_host(),
            encrypt: visit.starttls.is_some(),
            size: MAX_MESSAGE,
            submission: true,
            encrypted: visit.encrypted.clone(),
            plain_sign_in: ip.is_loopback() && visit.starttls.is_none(),
        };
        let desk = Sending {
            shared: self,
            ip,
            signed: Mutex::default(),
        };
        run_receiver(
            &self.state.thumbnails,
            visit.stream,
            visit.starttls,
            hello,
            &desk,
        )
        .await;
    }
}

impl Sending<'_> {
    /// Who's signed in, if their password still works, so deleting it
    /// stops an app that's still connected.
    async fn signed(&self) -> Option<User> {
        let (username, password) = {
            let signed = self.signed.lock().unwrap_or_else(PoisonError::into_inner);
            let signed = signed.as_ref()?;
            (signed.user.username.clone(), signed.password.clone())
        };
        let using = self
            .shared
            .state
            .identity
            .check_app_password(&username, &password, AppPasswordUse::Mail)
            .await
            .ok()??;
        Some(using.user)
    }
}

impl Desk for Sending<'_> {
    async fn answer(&self, ask: Ask) -> Answer {
        match ask {
            Ask::SignIn { username, password } => {
                match self.shared.sign_in(&username, &password, self.ip).await {
                    Some(signed) => {
                        *self.signed.lock().unwrap_or_else(PoisonError::into_inner) =
                            Some(Sender {
                                user: signed.user,
                                password,
                            });
                        Answer::reply(235, "2.7.0 Signed in")
                    }
                    None => {
                        Answer::reply(535, "5.7.8 That username or mail app password isn't right")
                    }
                }
            }
            Ask::Recipient { address, .. } => {
                if self.signed().await.is_none() {
                    return Answer::reply(530, "5.7.0 Sign in first");
                }
                let Ok(directory) = self.shared.state.addresses.directory().await else {
                    return Answer::reply(451, "4.3.0 Try again later");
                };
                match directory.find(&address) {
                    Destination::Nobody => Answer::reply(550, "5.1.1 Nobody here has that address"),
                    Destination::Invalid => Answer::reply(553, "5.1.3 That isn't an address"),
                    // Whether it can go anywhere depends on the From,
                    // which comes with the message.
                    _ => Answer::reply(250, "2.1.5 OK"),
                }
            }
            _ => Answer::reply(502, "5.5.1 Not here"),
        }
    }

    async fn deliver(&self, envelope: Envelope, message: Vec<u8>) -> Answer {
        let Some(user) = self.signed().await else {
            return Answer::reply(530, "5.7.0 Sign in first");
        };
        let state = &self.shared.state;
        let out = match state.submitted(&user, envelope.recipients, message).await {
            Ok(out) => out,
            Err((code, text)) => return Answer::reply(code, text),
        };
        match state.store.send(user.id, out).await {
            Ok(_) => Answer::reply(250, "2.0.0 On its way"),
            Err(Error::Storage(storage::Error::QuotaFull)) => Answer::reply(
                452,
                "4.3.1 Your storage is full, so this can't be kept in Sent",
            ),
            Err(Error::TooLarge) => Answer::reply(552, "5.3.4 That message is too large"),
            Err(err) => {
                tracing::warn!(%err, "couldn't send a mail app's message");
                Answer::reply(451, "4.3.0 Try again later")
            }
        }
    }
}

impl MailState {
    /// Works out where a mail app's message goes, as [`Self::outgoing`]
    /// does for a draft, or says why it can't go: an SMTP code and its
    /// text. `recipients` are the addresses the app gave, which include
    /// anyone in Bcc.
    pub(crate) async fn submitted(
        &self,
        me: &User,
        recipients: Vec<String>,
        mut contents: Vec<u8>,
    ) -> Result<Outgoing, (u16, String)> {
        let later = || (451, "4.3.0 Try again later".to_owned());
        let owner = me.id;
        let mut read = self
            .read_now(&contents)
            .await
            .ok_or_else(|| (554, "5.6.0 That message can't be read".to_owned()))?;
        let [from] = read.from.as_slice() else {
            return Err((
                550,
                "5.7.1 Say who the message is from, with one address".to_owned(),
            ));
        };
        let chosen = from.address.trim().to_lowercase();
        self.addresses.remember().await.map_err(|_| later())?;
        let directory = self.addresses.directory().await.map_err(|_| later())?;
        let own = directory.of(me);
        let alias = directory.sends_from(owner, &chosen);
        let account = match own.all.contains(&chosen) || alias.is_some() {
            true => None,
            false => Some(
                self.store
                    .account_at(owner, &chosen)
                    .await
                    .map_err(|_| later())?
                    .ok_or_else(|| {
                        (
                            550,
                            format!(
                                "5.7.1 You can't send from {chosen}. Choose one of your own \
                                 addresses as From."
                            ),
                        )
                    })?,
            ),
        };
        let from = match &account {
            Some(account) => account.address.clone(),
            None => alias.unwrap_or(chosen),
        };

        // Names come from the message, where it has them.
        let named: Vec<&Person> = read.to.iter().chain(&read.cc).chain(&read.bcc).collect();
        let mut people: Vec<Person> = recipients
            .into_iter()
            .map(|address| Person {
                name: named
                    .iter()
                    .find(|person| person.address.eq_ignore_ascii_case(&address))
                    .and_then(|person| person.name.clone()),
                address,
            })
            .collect();
        let going = destinations(
            &directory,
            owner,
            [&mut people, &mut Vec::new(), &mut Vec::new()],
            account.is_some(),
        )
        .map_err(|text| (550, format!("5.1.0 {text}")))?;

        // Apps nearly always say these. A message without them gets them,
        // as other servers would add them anyway.
        let host = from
            .rsplit_once('@')
            .map_or_else(|| directory.main().to_owned(), |(_, host)| host.to_owned());
        let sent = MessageId::generate();
        let mut added = String::new();
        let message_id = match read.message_id.clone() {
            Some(message_id) => message_id,
            None => {
                let message_id = format!("{}@{host}", sent.as_uuid());
                added.push_str(&format!("Message-ID: <{message_id}>\r\n"));
                read.message_id = Some(message_id.clone());
                message_id
            }
        };
        if read.sent_at.is_none() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            let now = i64::try_from(now).unwrap_or_default();
            added.push_str(&format!("Date: {}\r\n", Date::new(now).to_rfc822()));
            read.sent_at = Some(now);
        }
        if !added.is_empty() {
            contents.splice(0..0, added.into_bytes());
        }
        if contents.len() as u64 > MAX_MESSAGE {
            return Err((552, "5.3.4 That message is too large".to_owned()));
        }

        let to_self = going.here.iter().any(|(one, _)| *one == owner);
        Ok(Outgoing {
            draft: None,
            version: 0,
            id: sent,
            contents,
            read: Some(read),
            to: going
                .here
                .into_iter()
                .filter(|(one, _)| *one != owner)
                .collect(),
            to_self,
            from,
            outside: going.outside,
            via: account.map(|account| (account.id, message_id)),
            due: false,
        })
    }
}
