//! Runs fuzz targets over files or directories of inputs, without libFuzzer: also for Miri.
//!
//! `replay TARGET PATH...` prints each distinct panic with the shortest input that caused it.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

thread_local!(static PLACE: RefCell<String> = const { RefCell::new(String::new()) });

fn main() {
    let mut args = std::env::args().skip(1);
    let target: fn(&[u8]) = match args.next().as_deref() {
        Some("space_packet") => spacepackets_fuzz::space_packet,
        Some("pus_c") => spacepackets_fuzz::pus_c,
        Some("pus_a") => spacepackets_fuzz::pus_a,
        Some("cfdp_pdu") => spacepackets_fuzz::cfdp_pdu,
        Some("cfdp_tlv") => spacepackets_fuzz::cfdp_tlv,
        Some("uslp") => spacepackets_fuzz::uslp,
        Some("time") => spacepackets_fuzz::time,
        Some("time_math") => spacepackets_fuzz::time_math,
        Some("creators") => spacepackets_fuzz::creators,
        _ => panic!("replay TARGET PATH..."),
    };
    let mut paths: Vec<PathBuf> = args.map(PathBuf::from).collect();
    let mut files = Vec::new();
    while let Some(path) = paths.pop() {
        if path.is_dir() {
            paths.extend(std::fs::read_dir(path).unwrap().map(|e| e.unwrap().path()));
        } else {
            files.push(path);
        }
    }
    std::panic::set_hook(Box::new(|info| {
        let place = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()));
        let what = info.payload_as_str().unwrap_or("").lines().next();
        let text = format!("{} {}", place.unwrap_or_default(), what.unwrap_or(""));
        PLACE.with(|p| p.replace(text));
    }));
    let mut panics: BTreeMap<String, (usize, Vec<u8>)> = BTreeMap::new();
    for file in &files {
        let data = std::fs::read(file).unwrap();
        if std::panic::catch_unwind(|| target(&data)).is_err() {
            let text = PLACE.with(|p| p.take());
            // The numbers in the message differ from input to input.
            let (place, what) = text.split_once(' ').unwrap();
            let what: Vec<&str> = what.split(|c: char| c.is_ascii_digit()).collect();
            let what: Vec<&str> = what.into_iter().filter(|w| !w.is_empty()).collect();
            let key = format!(
                "{place} {}",
                what.join("N").chars().take(90).collect::<String>()
            );
            let entry = panics.entry(key).or_insert((0, data.clone()));
            entry.0 += 1;
            if data.len() < entry.1.len() {
                entry.1 = data;
            }
        }
    }
    println!("{} inputs, {} distinct panics", files.len(), panics.len());
    for (place, (count, data)) in &panics {
        println!("{count:6}  {place}\n        {data:02x?}");
    }
    std::process::exit(i32::from(!panics.is_empty()));
}
