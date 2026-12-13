//! Accordion Mail: mail at your own addresses, as in Gmail (decision 44 in
//! the `accordion` repo's `docs/decisions`).
//!
//! Each message is kept whole, as it arrived, in core's storage, and
//! counts toward its owner's storage limit. Mail's own tables say which
//! mailboxes it's in, its flags, its thread, and what the reader found in
//! it ([`message`]). A Maildir beside the rest of the data shows
//! everything as hard links, for any program that reads one ([`maildir`]).

mod maildir;
pub mod message;
mod reader;
mod store;
mod threads;

use accordion_core::db::Migration;
use accordion_module::{BoxFuture, Module, Routes, Services, StartError, Started, Stopping};

pub use store::{Error, Flag, Mailbox, Message, New, READ_TRIES, Reading, Role, Store};

/// The name Mail's migrations are recorded under, and what it keeps in
/// storage.
const OWNER: &str = "mail";

/// Mail's tables, in the order they were added.
static MIGRATIONS: &[Migration] = &[store::MIGRATION, threads::MIGRATION, maildir::MIGRATION];

/// The Mail module. Add it to the server's list of modules.
pub struct Mail;

impl Module for Mail {
    fn id(&self) -> &'static str {
        "mail"
    }

    fn name(&self) -> &'static str {
        "Mail"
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
            let reader = reader::Reader::new(store, &services);
            let (stopped, reading) = (stopping.clone(), stopping);
            Ok(Started {
                routes: Routes::default(),
                background: Some(Box::pin(async move {
                    tokio::join!(maildir.run(stopped), reader.run(reading));
                })),
            })
        })
    }
}
