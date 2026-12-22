//! Runs fuzz targets over files or directories of inputs, without libFuzzer: also for Miri.
//!
//! `replay TARGET PATH...` prints each distinct panic with the shortest input that caused it.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

// The panic hook stores the place and message of the last panic here.
thread_local!(static LAST_PANIC: RefCell<String> = const { RefCell::new(String::new()) });

fn main() {
    let mut args = std::env::args().skip(1);
    let target: fn(&[u8]) = match args.next().as_deref() {
        Some("space_packet") => spacepackets_fuzz::space_packet,
        Some("pus_c") => spacepackets_fuzz::pus_c,
        Some("pus_a") => spacepackets_fuzz::pus_a,
        Some("cfdp_pdu") => spacepackets_fuzz::cfdp_pdu,
        Some("cfdp_tlv") => spacepackets_fuzz::cfdp_tlv,
        Some("uslp") => spacepackets_fuzz::uslp,
        Some("encap") => spacepackets_fuzz::encap,
        Some("time") => spacepackets_fuzz::time,
        Some("time_math") => spacepackets_fuzz::time_math,
        Some("creators") => spacepackets_fuzz::creators,
        _ => panic!("replay TARGET PATH..."),
    };
    let mut paths: Vec<PathBuf> = args.map(PathBuf::from).collect();
    let mut files = Vec::new();
    while let Some(path) = paths.pop() {
        if path.is_dir() {
            paths.extend(
                std::fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        } else {
            files.push(path);
        }
    }
    std::panic::set_hook(Box::new(|info| {
        let place = info
            .location()
            .map(|location| format!("{}:{}", location.file(), location.line()));
        let message = info.payload_as_str().unwrap_or("").lines().next();
        let panic = format!("{} {}", place.unwrap_or_default(), message.unwrap_or(""));
        LAST_PANIC.with(|last_panic| last_panic.replace(panic));
    }));
    let mut panics: BTreeMap<String, (usize, Vec<u8>)> = BTreeMap::new();
    for file in &files {
        let data = std::fs::read(file).unwrap();
        if std::panic::catch_unwind(|| target(&data)).is_err() {
            let panic = LAST_PANIC.with(|last_panic| last_panic.take());
            // The numbers in the message differ from input to input. Panics which only differ in
            // numbers count as the same panic.
            let (place, message) = panic.split_once(' ').unwrap();
            let words: Vec<&str> = message
                .split(|c: char| c.is_ascii_digit())
                .filter(|word| !word.is_empty())
                .collect();
            let panic_kind = format!(
                "{place} {}",
                words.join("N").chars().take(90).collect::<String>()
            );
            let (count, shortest_input) = panics.entry(panic_kind).or_insert((0, data.clone()));
            *count += 1;
            if data.len() < shortest_input.len() {
                *shortest_input = data;
            }
        }
    }
    println!("{} inputs, {} distinct panics", files.len(), panics.len());
    for (panic_kind, (count, shortest_input)) in &panics {
        println!("{count:6}  {panic_kind}\n        {shortest_input:02x?}");
    }
    std::process::exit(i32::from(!panics.is_empty()));
}
