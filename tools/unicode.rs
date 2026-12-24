// Prints src/Engine/unicode.php: the characters Rust counts as letters, digits and numbers, so that the PHP engine and
// the Rust one split a statement at the same places. Run: rustc -O tools/unicode.rs -o unicode && ./unicode > src/Engine/unicode.php
fn ranges(name: &str, is: impl Fn(char) -> bool) {
    let mut found: Vec<(u32, u32)> = Vec::new();
    for c in (0x80..=0x10FFFFu32).filter_map(char::from_u32).filter(|c| is(*c)) {
        match found.last_mut() {
            Some(last) if last.1 + 1 == c as u32 => last.1 += 1,
            _ => found.push((c as u32, c as u32)),
        }
    }
    let list = |pick: fn(&(u32, u32)) -> u32| found.iter().map(|r| pick(r).to_string()).collect::<Vec<_>>().join(",");
    println!("    '{name}' => [[{}],\n        [{}]],", list(|r| r.0), list(|r| r.1));
}

fn main() {
    let (a, b, c) = char::UNICODE_VERSION;
    println!("<?php\n// Made by tools/unicode.rs from Unicode {a}.{b}.{c}. Do not edit. Per class: the first and the last character of each range.\nreturn [");
    ranges("word", char::is_alphanumeric);
    ranges("number", char::is_numeric);
    println!("];");
}
