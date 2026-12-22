use std::io::{self, IsTerminal};

pub fn interactive() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

pub fn header() {
    println!("RUST FILE SERVER");
    println!("────────────────────────────────────────────");
}

pub fn status(level: &str, message: &str) {
    let color = match level {
        " OK " => 32,
        "WARN" => 33,
        _ => 31,
    };
    println!(" \x1b[{color}m[{level}]\x1b[0m {message}");
}

pub fn separator() {
    println!("────────────────────────────────────────────");
}
