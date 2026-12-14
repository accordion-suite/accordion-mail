//! The sandbox launcher on its own, for the tests that read messages. On a
//! server, the server's own program is the launcher, and it answers
//! these commands too.

fn main() {
    let mut args = std::env::args_os().skip(1);
    match args
        .next()
        .and_then(|command| accordion_mail::answer(&command, args))
    {
        Some(code) => std::process::exit(code),
        None => accordion_sandbox::main(),
    }
}
