//! Reads one expression per line on stdin and parses each with Cloudflare's
//! wirefilter engine (0.6.1), printing "ok" or "error: <message>" per line.
//!
//! wirefilter 0.6.1 has no functions, arrays or maps, so the tests render
//! expressions with typed placeholder fields first (`to_wirefilter_06` in
//! tests/rules_language.py): s (String), i (Int), ip (IP), b (Bool).
//! Parsing also compiles every `matches` regex with Rust's regex crate.

use std::io::{self, BufRead, Write};
use wirefilter::{Scheme, Type};

fn main() {
    let mut scheme = Scheme::new();
    for (name, ty) in [("s", Type::Bytes), ("i", Type::Int), ("ip", Type::Ip), ("b", Type::Bool)] {
        scheme.add_field(name.to_string(), ty).unwrap();
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line.expect("stdin is UTF-8");
        match scheme.parse(&line) {
            Ok(_) => writeln!(out, "ok").unwrap(),
            Err(e) => writeln!(out, "error: {}", e.to_string().replace('\n', " | ")).unwrap(),
        }
        out.flush().unwrap();
    }
}
