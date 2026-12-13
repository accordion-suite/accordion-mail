# Accordion Mail

Mail for Accordion: mail at your own addresses, as in Gmail, kept on your own server. It's being built. So far it keeps messages, puts them in threads, mailboxes, and labels, and shows them as a Maildir. The web client, and sending and receiving mail, will follow.

This repo is part of [Accordion](https://github.com/accordion-suite/accordion), a self-hosted, zero-telemetry replacement for Google Workspace. Please open issues in the [main repo](https://github.com/accordion-suite/accordion/issues).

## How it fits together

Mail is a library crate, `accordion-mail`, that the server in the `accordion` repo will build in. It implements the `Module` trait from `accordion-module` ([decision 7](https://github.com/accordion-suite/accordion/blob/main/docs/decisions/0007-module-interface.md)). [Decision 44](https://github.com/accordion-suite/accordion/blob/main/docs/decisions/0044-the-mail-engine.md) explains the design and the order features are built in.

- **Messages are kept whole, as they arrived** (`src/store.rs`), in core's storage by the hash of their contents, so backups and damage checks cover them. Each counts toward its owner's storage limit. Core saves a message's contents and runs Mail's own statements in one transaction (`Storage::store_for`), so `deliver` returns only once both are safe on disk.
- **A message can be in several mailboxes,** as with Gmail's labels. Everyone has Inbox, Drafts, Sent, Archive, Spam, and Trash, and makes labels of their own. A slash nests one label in another. A message is always in at least one mailbox: taken out of its last one, it goes to Archive. Spam and Trash take it out of the rest, and remember where it was.
- **Messages are read in the sandbox** (`src/message.rs`), since anyone can send one. The server's own program answers `mail-read` there with who the message is from and to, its subject, what it replies to, the start of its text, and its attachments. `src/reader.rs` reads new messages in the background. One that can't be read is still kept, whole.
- **Threads come from message IDs** (`src/threads.rs`): a message joins the thread of any message it replies to, if the subject matches apart from `Re:` and the like. They join up in whatever order messages arrive.
- **A Maildir shows everything** (`src/maildir.rs`), in `storage/mail/<username>/` in the data folder, laid out as Dovecot and Courier do (Maildir++). Each file is a hard link to the stored message, so it takes no extra space, with the message's flags in its name. Accordion writes it and never reads it back. A change to a message notes it in the same transaction, and the Maildir follows, so a crash leaves only work to repeat.

## Building

Install Rust with [rustup](https://rustup.rs), then run these commands from the repo root:

```sh
cargo build --workspace
cargo test --workspace
```

The tests read messages in the sandbox, which needs a kernel with Landlock (Linux 5.13 or later).

To build against your own checkout of `accordion-core`, clone the workspace with `scripts/clone-workspace.sh` in the `accordion` repo. Before you commit `Cargo.lock`, push `accordion-core` and run `scripts/pin-versions.sh ../accordion-mail` from the `accordion` repo.

## License

[AGPL-3.0 or later](LICENSE)
