//! How each person's Mail looks, as Outlook lets them choose (decision 44):
//! conversations or single messages, where the reading pane is, and how
//! big the window for writing starts. It's kept on their account, so it
//! follows them to every browser. Phones always open messages on their own.

use accordion_core::db::rusqlite::{Connection, OptionalExtension};
use accordion_core::db::{Database, Migration};
use accordion_types::UserId;
use serde::{Deserialize, Serialize};

use crate::store::{Error, ensure_account};

pub(crate) const MIGRATION: Migration = Migration {
    version: 22,
    name: "How Mail looks",
    sql: "
        CREATE TABLE mail_view (
            owner_id BLOB PRIMARY KEY REFERENCES mail_accounts (owner_id) ON DELETE CASCADE,
            -- Each message on its own row, rather than conversations.
            single INTEGER NOT NULL DEFAULT 0 CHECK (single IN (0, 1)),
            pane TEXT NOT NULL DEFAULT 'off' CHECK (pane IN ('off', 'right', 'below')),
            writing TEXT NOT NULL DEFAULT 'window' CHECK (writing IN ('window', 'full'))
        ) STRICT, WITHOUT ROWID;
    ",
};

/// The kind of live hint someone's open pages get when it changes.
pub(crate) const HINT: &str = "mail.view";

/// Where an open conversation shows on a wide screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Pane {
    /// In place of the list, as in Gmail.
    #[default]
    Off,
    Right,
    Below,
}

/// How big the window for writing starts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Writing {
    #[default]
    Window,
    Full,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ViewSettings {
    /// Each message on its own row.
    pub single: bool,
    pub pane: Pane,
    pub writing: Writing,
}

fn named<T: for<'de> Deserialize<'de> + Default>(text: &str) -> T {
    // A newer server's choice this one doesn't know reads as the first.
    serde_json::from_value(serde_json::Value::String(text.to_owned())).unwrap_or_default()
}

fn name(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text,
        _ => unreachable!("choices are names"),
    }
}

/// How `owner`'s Mail looks.
pub(crate) fn view(conn: &Connection, owner: UserId) -> Result<ViewSettings, Error> {
    Ok(conn
        .prepare_cached("SELECT single, pane, writing FROM mail_view WHERE owner_id = ?1")?
        .query_row([owner.as_uuid()], |row| {
            Ok(ViewSettings {
                single: row.get(0)?,
                pane: named(&row.get::<_, String>(1)?),
                writing: named(&row.get::<_, String>(2)?),
            })
        })
        .optional()?
        .unwrap_or_default())
}

pub(crate) async fn set_view(
    db: &Database,
    owner: UserId,
    view: ViewSettings,
) -> Result<(), Error> {
    db.write(move |tx| {
        ensure_account(tx, owner)?;
        tx.execute(
            "INSERT INTO mail_view (owner_id, single, pane, writing) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (owner_id) DO UPDATE
             SET single = excluded.single, pane = excluded.pane, writing = excluded.writing",
            (
                owner.as_uuid(),
                view.single,
                name(&view.pane),
                name(&view.writing),
            ),
        )?;
        Ok(())
    })
    .await
}
