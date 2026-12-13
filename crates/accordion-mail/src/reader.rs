//! Reads messages in the background, in the sandbox, as they arrive.
//!
//! A message is kept before it's read, so one that can't be read is still
//! there, whole. It's tried a few times in case the sandbox was the
//! problem, and again when Accordion's reader gets better.

use std::time::Duration;

use accordion_core::thumbnails::Thumbnails;
use accordion_module::{Services, Stopping};

use crate::message::{COMMAND, Read};
use crate::store::{Error, Store, Waiting};

/// How long to wait after a message couldn't be read, before the next try.
const RETRY: Duration = Duration::from_secs(30);

pub(crate) struct Reader {
    store: Store,
    thumbnails: Thumbnails,
}

impl Reader {
    pub(crate) fn new(store: Store, services: &Services) -> Self {
        Self {
            store,
            thumbnails: services.thumbnails.clone(),
        }
    }

    /// Reads waiting messages until Mail stops.
    pub(crate) async fn run(self, stopping: Stopping) {
        let mut stopping = std::pin::pin!(stopping.wait());
        loop {
            let pause = tokio::select! {
                pause = self.round() => pause,
                () = &mut stopping => return,
            };
            tokio::select! {
                () = self.store.unread.notified() => {}
                () = async {
                    match pause {
                        true => tokio::time::sleep(RETRY).await,
                        false => std::future::pending().await,
                    }
                } => {}
                () = &mut stopping => return,
            }
        }
    }

    /// Reads every waiting message once. Returns whether some are left to
    /// try again.
    async fn round(&self) -> bool {
        let mut failed = false;
        let mut after = None;
        loop {
            let waiting = match self.store.waiting(after).await {
                Ok(waiting) => waiting,
                Err(err) => {
                    tracing::warn!(%err, "couldn't find the messages to read");
                    return true;
                }
            };
            let Some(last) = waiting.last() else {
                return failed;
            };
            after = Some(last.id);
            for message in &waiting {
                match self.read(message).await {
                    Ok(again) => failed |= again,
                    Err(err) => {
                        tracing::warn!(%err, message = %message.id, "couldn't keep what a message says");
                        failed = true;
                    }
                }
            }
        }
    }

    /// Reads one message. Returns whether it should be tried again.
    async fn read(&self, message: &Waiting) -> Result<bool, Error> {
        let contents = self.store.contents(message.hash).await?;
        match self.run_command(&contents).await {
            Ok(read) => {
                self.store.was_read(message.id, read.shortened()).await?;
                Ok(false)
            }
            Err(why) => {
                tracing::warn!(%why, message = %message.id, "couldn't read a message");
                self.store.not_read(message.id).await
            }
        }
    }

    async fn run_command(&self, contents: &[u8]) -> Result<Read, String> {
        let output = self.thumbnails.run_command(&[COMMAND], contents).await?;
        serde_json::from_slice(&output).map_err(|err| err.to_string())
    }
}
