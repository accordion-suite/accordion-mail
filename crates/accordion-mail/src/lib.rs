//! Accordion Mail: mail at your own addresses, as in Gmail (decision 44 in
//! the `accordion` repo's `docs/decisions`).
//!
//! Each message is kept whole, as it arrived, in core's storage, and
//! counts toward its owner's storage limit. Mail's own tables say which
//! mailboxes it's in, its flags, its thread, and what the reader found in
//! it ([`message`]). A Maildir beside the rest of the data shows
//! everything as hard links, for any program that reads one ([`maildir`]).

mod addresses;
mod aliases;
mod api;
mod apps;
mod bell;
mod compose;
mod conversations;
mod domains;
mod drafts;
mod frames;
pub mod gmail;
mod imap;
mod imap_frames;
mod imap_in;
mod imap_out;
mod importer;
mod incoming;
mod later;
mod linked;
mod maildir;
pub mod message;
mod outside;
mod pictures;
mod queue;
mod reader;
mod relay;
mod reports;
mod rules;
mod search;
mod setup;
pub mod show;
mod sign;
mod smtp;
mod smtp_in;
mod snooze;
mod spam;
mod store;
mod sts;
mod submission;
mod tabs;
mod threads;
mod tls;
mod view;
mod words;

use std::ffi::{OsStr, OsString};

use accordion_core::db::Migration;
use accordion_core::takeout::Product;
use accordion_module::{BoxFuture, Module, Routes, Services, StartError, Started, Stopping};

pub use bell::Ringing;
pub use conversations::{Change, Chosen, Conversation, Counted, Place, View, Was};
pub use drafts::{Answers, Draft, How};
pub use queue::{Undelivered, Waits};
pub use search::{Found, Wanted, Who};
pub use store::{Error, Flag, Mailbox, Message, New, READ_TRIES, Reading, Role, Store};
pub use tabs::Tab;
pub use tls::trust_for_tests;

/// The name Mail's migrations are recorded under, and what it keeps in
/// storage.
const OWNER: &str = "mail";

/// Mail's tables, in the order they were added.
static MIGRATIONS: &[Migration] = &[
    store::MIGRATION,
    threads::MIGRATION,
    maildir::MIGRATION,
    conversations::MIGRATION,
    drafts::MIGRATION,
    words::MIGRATION,
    bell::MIGRATION,
    domains::MIGRATION,
    incoming::MIGRATION,
    spam::MIGRATION,
    pictures::MIGRATION,
    sts::MIGRATION,
    relay::MIGRATION,
    reports::MIGRATION,
    importer::MIGRATION,
    tabs::MIGRATION,
    linked::MIGRATION,
    later::MIGRATION,
    snooze::MIGRATION,
    aliases::MIGRATION,
    rules::MIGRATION,
    view::MIGRATION,
    apps::MIGRATION,
    apps::DELETED_MIGRATION,
];

/// The commands [`answer`] knows.
pub const COMMANDS: &[&str] = &[
    gmail::COMMAND,
    imap_in::COMMAND,
    message::COMMAND,
    message::PART_COMMAND,
    reports::COMMAND,
    show::COMMAND,
    show::QUOTE_COMMAND,
    smtp_in::COMMAND,
    words::COMMAND,
];

/// Answers the commands the server's program runs in the sandbox for Mail:
/// reading a message and its words, showing or quoting it, taking a file
/// out of it, reading the reports in it, reading Gmail's mail from
/// Takeout, and speaking IMAP with mail apps. Returns the exit code, or `None` if `command` isn't one of
/// Mail's.
pub fn answer(command: &OsStr, args: impl Iterator<Item = OsString>) -> Option<i32> {
    match command.to_str()? {
        gmail::COMMAND => Some(gmail::main(args)),
        imap_in::COMMAND => Some(imap_in::main()),
        message::COMMAND => Some(message::main()),
        message::PART_COMMAND => Some(message::part_main(args)),
        reports::COMMAND => Some(reports::main()),
        show::COMMAND => Some(show::main(args)),
        show::QUOTE_COMMAND => Some(show::quote_main(args)),
        smtp_in::COMMAND => Some(smtp_in::main()),
        words::COMMAND => Some(words::main()),
        _ => None,
    }
}

/// What Mail converts from Google Takeout: Gmail. The server's program
/// answers the sandbox's `takeout-read` with these.
pub static TAKEOUT_PRODUCTS: [&dyn Product; 1] = [&gmail::Gmail];

/// The Mail module. Add it to the server's list of modules.
pub struct Mail;

impl Module for Mail {
    fn id(&self) -> &'static str {
        "mail"
    }

    fn name(&self) -> &'static str {
        "Mail"
    }

    fn takeout_products(&self) -> &'static [&'static dyn Product] {
        &TAKEOUT_PRODUCTS
    }

    /// Everyone's mail. Before Mail was first turned on, its tables don't
    /// exist, and it has none.
    fn data_size(&self, services: &Services) -> BoxFuture<Option<u64>> {
        let db = services.db.clone();
        Box::pin(async move { Some(store::size(&db).await.unwrap_or(0)) })
    }

    fn start(
        &self,
        services: Services,
        stopping: Stopping,
    ) -> BoxFuture<Result<Started, StartError>> {
        Box::pin(async move {
            let store = Store::open(&services).await?;
            let maildir = maildir::Maildir::open(store.clone(), &services)?;
            let addresses = addresses::Addresses::new(&services);
            let incoming = incoming::Incoming::new(store.clone(), &services, addresses.clone());
            let ears = incoming.ears();
            let state =
                api::MailState::new(&services, store.clone(), addresses.clone(), ears.clone());
            let later = later::Later::new(state.clone());
            let apps = apps::Apps::new(state.clone(), &services);
            let finder = setup::Finder::new(state.clone());
            let api = api::routes(state);
            if !domains::all(&services.db).await?.is_empty() {
                // Other servers find this one by it, and send mail to it.
                services.internet.publish(Some(addresses::SENDER));
                ears.listen(true);
            }
            let outside = outside::Outside::new(store.clone(), &services, addresses.clone());
            let queue = queue::Queue::new(store.clone(), &services, addresses.clone());
            let indexer = words::Indexer::new(store.clone(), &services);
            let learner = spam::Learner::new(store.db.clone());
            let fetcher = linked::Fetcher::new(store.clone(), &services);
            // Gmail's mail from Takeout, while Mail is on.
            let importing =
                services
                    .takeout
                    .add_importer(std::sync::Arc::new(importer::GmailImporter::new(
                        store.clone(),
                    )));
            let snoozes = snooze::Snoozes::new(store.clone());
            let rules = rules::Rules::new(store.clone(), &services, addresses.clone());
            let reader = reader::Reader::new(store, &services);
            let (
                stopped,
                delivering,
                sending,
                indexing,
                reading,
                receiving,
                learning,
                waiting,
                snoozing,
                ruling,
                serving,
                finding,
            ) = (
                stopping.clone(),
                stopping.clone(),
                stopping.clone(),
                stopping.clone(),
                stopping.clone(),
                stopping.clone(),
                stopping.clone(),
                stopping.clone(),
                stopping.clone(),
                stopping.clone(),
                stopping.clone(),
                stopping.clone(),
            );
            Ok(Started {
                routes: Routes {
                    api: Some(api),
                    ..Routes::default()
                },
                background: Some(Box::pin(async move {
                    tokio::join!(
                        maildir.run(stopped),
                        queue.run(delivering),
                        outside.run(sending),
                        indexer.run(indexing),
                        reader.run(reading),
                        incoming.run(receiving),
                        learner.run(learning),
                        later.run(waiting),
                        snoozes.run(snoozing),
                        rules.run(ruling),
                        apps.run(serving),
                        finder.run(finding),
                        fetcher.run(stopping)
                    );
                    drop(importing);
                })),
            })
        })
    }
}
