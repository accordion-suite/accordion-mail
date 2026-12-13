//! The sandbox launcher on its own, for the tests that read messages. On a
//! server, the server's own program is the launcher, and it answers
//! `mail-read` too.

use accordion_mail::message;

fn main() {
    match std::env::args_os().nth(1) {
        Some(command) if command == message::COMMAND => std::process::exit(message::main()),
        _ => accordion_sandbox::main(),
    }
}
