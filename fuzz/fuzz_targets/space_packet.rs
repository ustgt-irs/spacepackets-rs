#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| spacepackets_fuzz::space_packet(data));
