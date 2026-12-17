//! The sandbox launcher on its own, for the tests that read messages. On a
//! server, the server's own program is the launcher, and it answers
//! these commands too.

fn main() {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    if command.as_deref() == Some(accordion_core::takeout::COMMAND.as_ref()) {
        let products = &accordion_mail::TAKEOUT_PRODUCTS;
        std::process::exit(accordion_core::takeout::reader::main(args, products));
    }
    match command.and_then(|command| accordion_mail::answer(&command, args)) {
        Some(code) => std::process::exit(code),
        None => accordion_sandbox::main(),
    }
}
