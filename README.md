# Accordion Mail

Mail for Accordion: mail at your own addresses, as in Gmail, kept on your own server. It's being built. So far you can read, organize, find, and write messages in the web app. They reach everyone who has an account on the same server, and with a domain of your own, anyone else, and mail from other servers comes in, past a spam filter that learns from what each person marks. For now, the module starts turned off.

This repo is part of [Accordion](https://github.com/accordion-suite/accordion), a self-hosted, zero-telemetry replacement for Google Workspace. Please open issues in the [main repo](https://github.com/accordion-suite/accordion/issues).

## How it fits together

Mail is a library crate, `accordion-mail`, that the server in the `accordion` repo builds in. It implements the `Module` trait from `accordion-module` ([decision 7](https://github.com/accordion-suite/accordion/blob/main/docs/decisions/0007-module-interface.md)). [Decision 44](https://github.com/accordion-suite/accordion/blob/main/docs/decisions/0044-the-mail-engine.md) explains the design and the order features are built in.

- **Messages are kept whole, as they arrived** (`src/store.rs`), in core's storage by the hash of their contents, so backups and damage checks cover them. Each counts toward its owner's storage limit. Core saves a message's contents and runs Mail's own statements in one transaction (`Storage::store_for`), so `deliver` returns only once both are safe on disk.
- **A message can be in several mailboxes,** as with Gmail's labels. Everyone has Inbox, Drafts, Sent, Archive, Spam, and Trash, and makes labels of their own. A slash nests one label in another. A message is always in at least one mailbox: taken out of its last one, it goes to Archive. Spam and Trash take it out of the rest, and remember where it was.
- **Messages are read in the sandbox** (`src/message.rs`), since anyone can send one. The server's own program answers `mail-read` there with who the message is from and to, its subject, what it replies to, the start of its text, and its attachments. `src/reader.rs` reads new messages in the background. One that can't be read is still kept, whole.
- **Threads come from message IDs** (`src/threads.rs`): a message joins the thread of any message it replies to, if the subject matches apart from `Re:` and the like. They join up in whatever order messages arrive.
- **Lists show conversations** (`src/conversations.rs`), with a row for each that has a message in the mailbox, newest first. A change to some returns how each message was, which is all that undoing it takes.
- **Search finds words anywhere in a message** (`src/words.rs` and `src/search.rs`): its subject, people, text, and attachments' names. The words are in an SQLite full-text index of Mail's own, `cache/mail-search.db`, which backups leave out, since Mail makes it again from the messages. The sandbox reads each message's text (`mail-words`). Every change to what a message says leaves a row to catch up with, put there by a database trigger. Where a message is and whether it's read stay in the main database, so a search is right about those at once.
- **The bell shows new messages until they're read** (`src/bell.rs`). Mail answers for them itself, rather than through core's event log, which would keep a message's sender and subject for a year after it's deleted.
- **A message's page can't run or fetch anything** (`src/show.rs`). The sandbox answers `mail-show` with the message's HTML, written again from a list of tags and attributes that are known to be safe, with anything that names an address taken out of its styles. The server sends it with a policy that allows no scripts and no other server, and the web app shows it in a frame with scripts off.
- **Everyone has an address from the start** (`src/addresses.rs`): their username at the server's own name, such as `sam@home.example.com`. With a domain, they have one there too, which new messages come from. Mail remembers every name the server has had and every address someone has had, so old ones keep working.
- **Drafts are messages too** (`src/drafts.rs`), so they show in Drafts, in their conversation, and in the Maildir. What the person wrote is kept beside each one, with its files. Every save says which version it was made from, so two windows can't write over each other.
- **Sending is one transaction:** the whole message (`src/compose.rs`) goes to Sent, its draft goes, and everyone it's for goes in a queue. `src/queue.rs` gives each person their copy in the transaction that takes them out of the queue, so nobody gets it twice or not at all. Mail to someone whose storage is full is tried for three days, and then the sender is told.
- **A domain takes three records** (`src/domains.rs`): SPF, DKIM, and DMARC, which let other servers tell that its mail comes from here. Where the server's DNS host has the domain, Accordion changes them, adding itself to an SPF record that's there and leaving the rest. Elsewhere, an admin copies them. Nobody sends from a domain until its own name servers give the records out.
- **Mail for other servers has a queue of its own** (`src/outside.rs`). It's signed with the domain's key (`src/sign.rs`) and handed straight to the servers that take the other domain's mail (`src/smtp.rs`), encrypted if they offer it. One that isn't ready gets it again, less and less often, for four days. A refusal, or four days without luck, puts a message in the sender's Inbox that says why.
- **Mail from other servers comes to a receiver in the sandbox** (`src/smtp_in.rs`), one for each connection, since it reads whatever the internet sends. The server listens on port 25 and hands each connection to `src/incoming.rs`, which passes bytes between the other server and the receiver through a local socket (`src/frames.rs`), starts encryption when the receiver asks, so the certificate's key stays out of the sandbox, and answers the receiver's questions: who an address belongs to, and the lookups for SPF, DKIM, and DMARC. The receiver checks those with `mail-auth`. A message that fails them goes to Spam with a warning, and one that says it's from this server's own domain and fails is refused. The other server hears that a message is taken only after every copy is kept. A test address and the domain's MX records are set up in Settings (`src/api/receiving.rs`).
- **Each person's spam filter learns from what they mark** (`src/spam.rs`). The receiver reads a message's words as it arrives and gives them to the server as numbers, which stay with the message. **Report spam** teaches the filter that a message is spam, and **Not spam**, or reading it and keeping it for a week, that it's good. Once it has learned from 10 spam messages and 20 good ones, it puts what it's sure of in Spam, working out how likely a message is to be spam as SpamBayes and bogofilter do. Mail from someone the person has written to, that passed the checks, is never its to move. Nothing about anyone's mail leaves the server, and no blocklist is asked.
- **Pictures from the internet wait until someone asks** (`src/pictures.rs`). The page a message is shown as leaves them out, and says how many there are. **Show pictures** asks for the page again with each picture's address replaced by its place in the message, so the browser asks this server, which fetches only the addresses the reader's own message has, through the server's `Internet::fetch`. That reaches only the public internet, and what comes back is shown only if it's a picture. **Always from this sender** keeps the sender on the person's list, except for mail that failed the checks or is in Spam. A forward keeps the pictures where they are.
- **Mail connects to nothing itself.** Lookups, records, and connections go through the server (`Services::internet`), which lists them on the Network page. The tests put a stand-in there, with mail servers of their own.
- **The web app uses a JSON API** (`src/api.rs` and `src/api/`), at `/api/mail`. A test checks that nobody reaches anyone else's mail through any address in it.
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
